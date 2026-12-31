import mod from './deps.js';
export const {
  DEPS_SCORER_VERSION,
  parsePackageJson, parsePackageLock, parseRequirements,
  toSbom, matchVulns, evaluateDeps, queryOsv, purl,
  cmpVer, cvss3BaseScore, severityLabel, isLicenseAllowed,
} = mod;
export default mod;
