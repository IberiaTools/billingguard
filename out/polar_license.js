"use strict";
const POLAR_TIMEOUT_MS = 15000;
const POLAR_VALIDATE_URL = "https://api.polar.sh/v1/customer-portal/license-keys/validate";

                                                   

                                     
                 
                    
                 
                                    
                       
                     
                     
                  
 

                                       
                         
                     
                         
                         
                                           
                 
                      
 

function asRecord(value         )                                 {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value                           )
    : null;
}

function resolveTier(
  benefitId                    ,
  options                      ,
  raw                         
)              {
  if (benefitId && options.teamBenefitId && benefitId === options.teamBenefitId) return "team";
  if (benefitId && options.soloBenefitId && benefitId === options.soloBenefitId) return "solo";
  const keyObj = asRecord(raw.license_key);
  const meta = asRecord(keyObj?.meta) ?? asRecord(raw.meta);
  const metaTier = typeof meta?.tier === "string" ? meta.tier.toLowerCase() : "";
  if (metaTier === "team") return "team";
  if (Number(keyObj?.limit_usage ?? 0) >= 10) return "team";
  return "solo";
}

function isCacheFresh(cached                                       , nowMs        , ttlMs        )          {
  if (!cached || !cached.valid) return false;
  if (cached.expiresAt) {
    const expMs = Date.parse(cached.expiresAt);
    if (!Number.isNaN(expMs) && expMs <= nowMs) return false;
  }
  if (typeof cached.checkedAtMs === "number") {
    return nowMs - cached.checkedAtMs <= ttlMs;
  }
  return false;
}

async function validatePolarLicense(
  licenseKey                    ,
  organizationId                    ,
  options                       = {}
)                              {
  const key = (licenseKey ?? "").trim();
  const orgId = (organizationId ?? "").trim();
  const nowMs = options.nowMs ?? Date.now();
  const cacheTtlMs = options.cacheTtlMs ?? 24 * 3600 * 1000;

  if (!key || !orgId) {
    return {
      valid: false,
      tier: "free",
      status: "missing_credentials",
      source: "none",
      message: "No Polar.sh license key/organization ID provided; running MIT Free Core.",
    };
  }

  const fetchImpl = options.fetchFn ?? fetch;
  const timeoutMs = Math.min(Math.max(100, options.timeoutMs ?? POLAR_TIMEOUT_MS), POLAR_TIMEOUT_MS);

  try {
    const res = await fetchImpl(POLAR_VALIDATE_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ key, organization_id: orgId }),
      signal: AbortSignal.timeout(timeoutMs),
    });

    if (!res.ok) {
      return {
        valid: false,
        tier: "free",
        status: `http_${res.status}`,
        source: "live",
        message: `Polar.sh validation returned HTTP ${res.status}.`,
      };
    }

    const data = asRecord(await res.json()) ?? {};
    const status = typeof data.status === "string" ? data.status.toLowerCase() : "unknown";
    const expiresAt = typeof data.expires_at === "string" ? data.expires_at : undefined;
    const benefitId = typeof data.benefit_id === "string" ? data.benefit_id : undefined;
    const expired = Boolean(expiresAt && Date.parse(expiresAt) <= nowMs);

    if (status === "granted" && !expired) {
      const tier = resolveTier(benefitId, options, data);
      return {
        valid: true,
        tier,
        status: "granted",
        source: "live",
        checkedAtMs: nowMs,
        expiresAt,
        benefitId,
        message: `Active Polar.sh ${tier.toUpperCase()} license verified.`,
      };
    }

    return {
      valid: false,
      tier: "free",
      status: expired ? "expired" : status,
      source: "live",
      expiresAt,
      benefitId,
      message: `Polar.sh license inactive (status=${expired ? "expired" : status}).`,
    };
  } catch {
    if (isCacheFresh(options.cachedStatus, nowMs, cacheTtlMs) && options.cachedStatus) {
      return {
        ...options.cachedStatus,
        source: "cache",
        message: `Offline fallback: using cached Polar.sh ${options.cachedStatus.tier.toUpperCase()} license.`,
      };
    }
    return {
      valid: false,
      tier: "free",
      status: "network_error",
      source: "none",
      message: "Polar.sh unreachable and no valid cached license within 24h grace window.",
    };
  }
}

exports.validatePolarLicense = validatePolarLicense;
exports.POLAR_TIMEOUT_MS = POLAR_TIMEOUT_MS;
exports.POLAR_VALIDATE_URL = POLAR_VALIDATE_URL;
