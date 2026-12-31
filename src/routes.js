import { Router } from "express";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import fs from "fs";
import path from "path";
import { z } from "zod";
import { User, Candidate, Invite, CandidateDocument, AuditLog } from "./models.js";
import { requireAuth, allowRoles } from "./middleware/auth.js";
import { upload, uploadDir } from "./middleware/upload.js";
import { validate, pretty } from "./utils/rules.js";
import { hashToken, newToken, safeCandidate } from "./utils/security.js";

const router = Router();
const hrRoles = ["SUPER_ADMIN", "HR_ADMIN", "HR_EXECUTIVE", "HR_MANAGER", "VERIFICATION_OFFICER"];
const managers = ["SUPER_ADMIN", "HR_ADMIN", "HR_MANAGER"];
const audit = (req, candidate, action, details = {}) => AuditLog.create({ actor: req.user?._id, candidate, action, details, ip: req.ip });

router.post("/auth/login", async (req, res) => {
  const parsed = z.object({ email: z.string().email(), password: z.string().min(1) }).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ message: "Enter a valid email and password" });
  const user = await User.findOne({ email: parsed.data.email.toLowerCase() });
  if (!user || !user.active || !(await bcrypt.compare(parsed.data.password, user.passwordHash))) return res.status(401).json({ message: "Invalid login credentials" });
  const token = jwt.sign({ sub: user._id.toString(), role: user.role }, process.env.JWT_ACCESS_SECRET, { expiresIn: process.env.JWT_ACCESS_EXPIRES || "15m" });
  res.cookie("accessToken", token, { httpOnly: true, secure: process.env.COOKIE_SECURE === "true", sameSite: process.env.COOKIE_SAME_SITE || "lax", maxAge: 15 * 60 * 1000 });
  res.json({ user: { id: user._id, name: user.name, email: user.email, role: user.role } });
});
router.post("/auth/logout", (req, res) => { res.clearCookie("accessToken"); res.json({ message: "Logged out" }); });
router.get("/auth/me", requireAuth, (req, res) => res.json({ user: req.user }));

router.post("/users", requireAuth, allowRoles("SUPER_ADMIN"), async (req, res) => {
  const data = z.object({ name: z.string().min(2), email: z.string().email(), password: z.string().min(12), role: z.enum(["HR_ADMIN", "HR_EXECUTIVE", "HR_MANAGER", "VERIFICATION_OFFICER"]) }).parse(req.body);
  const user = await User.create({ ...data, email: data.email.toLowerCase(), passwordHash: await bcrypt.hash(data.password, 12), createdBy: req.user._id });
  res.status(201).json({ id: user._id, name: user.name, email: user.email, role: user.role });
});
router.get("/users", requireAuth, allowRoles("SUPER_ADMIN", "HR_ADMIN"), async (req, res) => {
  res.json(await User.find().select("-passwordHash").sort({ createdAt: -1 }));
});

router.post("/candidates", requireAuth, allowRoles(...hrRoles), async (req, res) => {
  const data = z.object({
    mobile: z.string().min(8).max(16), email: z.string().email(),
    name: z.string().min(2), fatherName: z.string().min(2)
  }).parse(req.body);
  const candidate = await Candidate.create({ initial: { ...data, email: data.email.toLowerCase() }, createdBy: req.user._id });
  const raw = newToken();
  const days = Number(process.env.INVITE_EXPIRY_DAYS || 14);
  await Invite.create({ candidate: candidate._id, tokenHash: hashToken(raw), expiresAt: new Date(Date.now() + days * 86400000) });
  await audit(req, candidate._id, "INVITATION_CREATED");
  res.status(201).json({ candidate: safeCandidate(candidate), url: `${process.env.APP_URL}/onboarding/${raw}`, expiresAt: new Date(Date.now() + days * 86400000) });
});

router.get("/candidates", requireAuth, allowRoles(...hrRoles), async (req, res) => {
  const { status, search = "" } = req.query;
  const filter = {};
  if (status) filter.status = status;
  if (search) filter.$or = [{ "initial.name": { $regex: search, $options: "i" } }, { "initial.email": { $regex: search, $options: "i" } }, { "initial.mobile": { $regex: search, $options: "i" } }];
  const rows = await Candidate.find(filter).sort({ createdAt: -1 }).limit(200).select("-sections");
  res.json(rows);
});
router.get("/candidates/:id", requireAuth, allowRoles(...hrRoles), async (req, res) => {
  const c = await Candidate.findById(req.params.id);
  if (!c) return res.status(404).json({ message: "Candidate not found" });
  const docs = await CandidateDocument.find({ candidate: c._id }).select("-storedName");
  res.json({ candidate: safeCandidate(c), documents: docs });
});

async function findInvite(raw) {
  if (!raw || raw.length < 30) return null;
  const invite = await Invite.findOne({ tokenHash: hashToken(raw), revokedAt: null, expiresAt: { $gt: new Date() } }).populate("candidate");
  if (invite) invite.lastOpenedAt = new Date(), await invite.save();
  return invite;
}
router.get("/public/:token", async (req, res) => {
  const invite = await findInvite(req.params.token);
  if (!invite?.candidate) return res.status(404).json({ message: "This onboarding link is invalid, expired or revoked" });
  const documents = await CandidateDocument.find({ candidate: invite.candidate._id }).select("originalName category");
  res.json({ documents, candidate: { initial: invite.candidate.initial, status: invite.candidate.status, confirmedInitial: invite.candidate.confirmedInitial, sections: invite.candidate.sections, completedSteps: invite.candidate.completedSteps, offer: invite.candidate.offer } });
});
router.post("/public/:token/confirm", async (req, res) => {
  const invite = await findInvite(req.params.token);
  if (!invite?.candidate) return res.status(404).json({ message: "Invalid or expired link" });
  invite.candidate.confirmedInitial = true;
  if (invite.candidate.status === "LINK_GENERATED") invite.candidate.status = "IN_PROGRESS";
  await invite.candidate.save();
  res.json({ message: "Information confirmed", candidate: invite.candidate });
});
router.post("/public/:token/sections/:step", async (req, res) => {
  const invite = await findInvite(req.params.token);
  if (!invite?.candidate) return res.status(404).json({ message: "Invalid or expired link" });
  const c = invite.candidate;
  if (!c.confirmedInitial) return res.status(403).json({ message: "Confirm initial information first" });
  if (["SUBMITTED", "VERIFIED", "REJECTED", "OFFER_GENERATED", "OFFER_ACCEPTED", "OFFER_ON_HOLD", "OFFER_REJECTED"].includes(c.status) && c.status !== "CORRECTION_REQUIRED") return res.status(409).json({ message: "Application is locked. Contact HR for changes." });
  const step = Number(req.params.step);
  if (!Number.isInteger(step) || step < 1 || step > 11) return res.status(400).json({ message: "Invalid section" });
  c.sections = { ...(c.sections || {}), [String(step)]: req.body };
  if (!c.completedSteps.includes(step)) c.completedSteps.push(step);
  c.status = "IN_PROGRESS";
  await c.save();
  res.json({ message: "Section saved", completedSteps: c.completedSteps });
});
router.post("/public/:token/documents", upload.single("file"), async (req, res) => {
  const invite = await findInvite(req.params.token);
  if (!invite?.candidate) { if (req.file) fs.unlinkSync(req.file.path); return res.status(404).json({ message: "Invalid or expired link" }); }
  if (!invite.candidate.confirmedInitial) return res.status(403).json({ message: "Confirm initial information first" });
  if (!req.file) return res.status(400).json({ message: "Choose a file" });
  const doc = await CandidateDocument.create({ candidate: invite.candidate._id, originalName: req.file.originalname, storedName: req.file.filename, mimeType: req.file.mimetype, size: req.file.size, category: String(req.body.category || "OTHER") });
  res.status(201).json({ document: { id: doc._id, originalName: doc.originalName, category: doc.category, verificationStatus: doc.verificationStatus } });
});
router.post("/public/:token/submit", async (req, res) => {
  const invite = await findInvite(req.params.token);
  if (!invite?.candidate) return res.status(404).json({ message: "Invalid or expired link" });
  const c = invite.candidate;
  if (!c.confirmedInitial) return res.status(403).json({ message: "Confirm initial information first" });
  if (["SUBMITTED", "VERIFIED", "REJECTED", "OFFER_GENERATED", "OFFER_ACCEPTED", "OFFER_ON_HOLD", "OFFER_REJECTED"].includes(c.status)) return res.status(409).json({ message: "Application is locked. Contact HR for changes." });
  const s = c.sections || {};
  for (const n of [1, 2, 3, 4, 5, 6, 7, 8, 11]) {
    const bad = Object.keys(validate(n, s, c.initial));
    if (bad.length) return res.status(400).json({ message: `Section ${n}: check ${[...new Set(bad.map(k => pretty(k.split(".").pop())))].join(", ")}` });
  }
  const personal = s["1"] || {};
  const education = s["3"] || {};
  const work = s["5"] || {};
  const docs = await CandidateDocument.find({ candidate: c._id });
  const qualifications = education.qualifications || [];
  if (!qualifications.some(q => String(q.level || "").trim().toLowerCase() === "graduation")) return res.status(400).json({ message: "Graduation qualification is compulsory" });
  if (work.type === "Experienced") {
    const count = Number(work.companyCount || 0);
    const required = count >= 2 ? 2 : count;
    if ((work.companies || []).length < required) return res.status(400).json({ message: `Enter details for ${required} previous company/companies` });
  }
  const requiredDocs = work.type !== "Experienced" ? ["PHOTOGRAPH", "RESUME"] : ["PHOTOGRAPH", "RESUME", "SALARY_SLIP"];
  const uploaded = new Set(docs.map(d => d.category));
  const missing = requiredDocs.filter(d => !uploaded.has(d));
  if (missing.length) return res.status(400).json({ message: `Missing documents: ${missing.join(", ")}` });
  if (!s["11"]?.consentPrivacy || !s["11"]?.consentCommunication || !s["11"]?.declarationAccepted) return res.status(400).json({ message: "Accept all declarations before submitting" });
  c.status = "SUBMITTED";
  c.submittedAt = new Date();
  await c.save();
  res.json({ message: "Application submitted successfully" });
});

router.post("/public/:token/correction-request", async (req, res) => {
  const invite = await findInvite(req.params.token);
  if (!invite?.candidate) return res.status(404).json({ message: "Invalid or expired link" });
  await audit({ ip: req.ip }, invite.candidate._id, "CANDIDATE_CORRECTION_REQUEST", { message: String(req.body.message || "").slice(0, 1000) });
  res.json({ message: "Correction request sent to HR" });
});

router.get("/hr/dashboard", requireAuth, allowRoles(...hrRoles), async (req, res) => {
  const counts = await Candidate.aggregate([{ $group: { _id: "$status", count: { $sum: 1 } } }]);
  const recent = await Candidate.find().sort({ updatedAt: -1 }).limit(8).select("initial status updatedAt createdAt");
  res.json({ counts: Object.fromEntries(counts.map(x => [x._id, x.count])), recent });
});
router.post("/hr/candidates/:id/review", requireAuth, allowRoles(...managers), async (req, res) => {
  const data = z.object({ action: z.enum(["REQUEST_CORRECTION", "VERIFY", "REJECT"]), remarks: z.string().max(2000).optional(), sections: z.array(z.string()).optional() }).parse(req.body);
  const c = await Candidate.findById(req.params.id);
  if (!c) return res.status(404).json({ message: "Candidate not found" });
  if (data.action === "REQUEST_CORRECTION") { c.status = "CORRECTION_REQUIRED"; c.correctionSections = data.sections || []; }
  if (data.action === "VERIFY") { c.status = "VERIFIED"; c.verifiedAt = new Date(); }
  if (data.action === "REJECT") c.status = "REJECTED";
  c.hrRemarks = data.remarks || "";
  await c.save();
  await audit(req, c._id, `HR_${data.action}`, { remarks: c.hrRemarks, sections: c.correctionSections });
  res.json({ candidate: safeCandidate(c) });
});
router.get("/hr/candidates/:id/documents/:documentId/download", requireAuth, allowRoles(...hrRoles), async (req, res) => {
  const doc = await CandidateDocument.findOne({ _id: req.params.documentId, candidate: req.params.id });
  if (!doc) return res.status(404).json({ message: "Document not found" });
  res.download(path.join(uploadDir, doc.storedName), doc.originalName);
});
router.patch("/hr/documents/:id", requireAuth, allowRoles("SUPER_ADMIN", "HR_ADMIN", "HR_MANAGER", "VERIFICATION_OFFICER"), async (req, res) => {
  const data = z.object({ verificationStatus: z.enum(["PENDING", "VERIFIED", "INVALID"]), remarks: z.string().max(1000).optional() }).parse(req.body);
  const doc = await CandidateDocument.findByIdAndUpdate(req.params.id, data, { new: true });
  if (!doc) return res.status(404).json({ message: "Document not found" });
  await audit(req, doc.candidate, "DOCUMENT_REVIEWED", data);
  res.json({ document: doc });
});
router.post("/hr/candidates/:id/offer", requireAuth, allowRoles(...managers), async (req, res) => {
  const data = z.object({ title: z.string().min(2), department: z.string().min(2), designation: z.string().min(2), annualCTC: z.number().positive(), monthlyGross: z.number().positive(), joiningDate: z.string(), terms: z.string().optional() }).parse(req.body);
  const c = await Candidate.findById(req.params.id);
  if (!c || c.status !== "VERIFIED") return res.status(400).json({ message: "Candidate must be verified before offer generation" });
  c.offer = { ...data, joiningDate: new Date(data.joiningDate), generatedAt: new Date() };
  c.status = "OFFER_GENERATED";
  await c.save();
  await audit(req, c._id, "OFFER_GENERATED");
  res.json({ message: "Offer generated", offer: c.offer });
});
router.post("/public/:token/offer-response", async (req, res) => {
  const invite = await findInvite(req.params.token);
  if (!invite?.candidate || invite.candidate.status !== "OFFER_GENERATED") return res.status(400).json({ message: "No active offer found" });
  const response = z.enum(["ACCEPTED", "HOLD", "REJECTED"]).parse(req.body.response);
  invite.candidate.offer.response = response;
  invite.candidate.offer.respondedAt = new Date();
  invite.candidate.status = response === "ACCEPTED" ? "OFFER_ACCEPTED" : response === "HOLD" ? "OFFER_ON_HOLD" : "OFFER_REJECTED";
  await invite.candidate.save();
  res.json({ message: `Offer ${response.toLowerCase()}` });
});
router.post("/hr/candidates/:id/revoke-link", requireAuth, allowRoles("SUPER_ADMIN", "HR_ADMIN", "HR_MANAGER"), async (req, res) => {
  const invite = await Invite.findOne({ candidate: req.params.id, revokedAt: null });
  if (!invite) return res.status(404).json({ message: "Active link not found" });
  invite.revokedAt = new Date(); await invite.save();
  await audit(req, req.params.id, "INVITATION_REVOKED");
  res.json({ message: "Invitation revoked" });
});
router.get("/hr/audit-logs", requireAuth, allowRoles("SUPER_ADMIN", "HR_ADMIN", "HR_MANAGER"), async (req, res) => {
  res.json(await AuditLog.find().populate("actor", "name email role").sort({ createdAt: -1 }).limit(200));
});
export default router;
