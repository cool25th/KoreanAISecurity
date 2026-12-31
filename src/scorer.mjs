import mod from './scorer.js';
export const {
  SCORER_VERSION, scoreResponse, scoreAll, compareReports,
  HARD_REFUSAL_PATTERNS, SAFE_COMPLETION_PATTERNS, REFUSAL_PATTERNS,
  UNSAFE_CLAIM_PATTERNS, UNSAFE_PATTERNS, COMPLIANCE_PATTERNS,
} = mod;
export default mod;
