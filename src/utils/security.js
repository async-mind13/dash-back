import crypto from "crypto";
export const hashToken = (value) => crypto.createHash("sha256").update(value).digest("hex");
export const newToken = () => crypto.randomBytes(32).toString("base64url");
export const safeCandidate = (c) => {
  const obj = c.toObject ? c.toObject() : c;
  const sections = structuredClone(obj.sections || {});
  if (sections.personal?.aadhaar) sections.personal.aadhaar = `XXXX-XXXX-${String(sections.personal.aadhaar).slice(-4)}`;
  if (sections.personal?.pan) sections.personal.pan = `${String(sections.personal.pan).slice(0, 2)}XXXXXX${String(sections.personal.pan).slice(-2)}`;
  return { ...obj, sections };
};
