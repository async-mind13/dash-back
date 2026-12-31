import mongoose from "mongoose";

const { Schema, model } = mongoose;

const userSchema = new Schema({
  name: { type: String, required: true, trim: true },
  email: { type: String, required: true, unique: true, lowercase: true, trim: true },
  passwordHash: { type: String, required: true },
  role: { type: String, enum: ["SUPER_ADMIN", "HR_ADMIN", "HR_EXECUTIVE", "HR_MANAGER", "VERIFICATION_OFFICER"], default: "HR_EXECUTIVE" },
  active: { type: Boolean, default: true },
  createdBy: { type: Schema.Types.ObjectId, ref: "User" }
}, { timestamps: true });

const candidateSchema = new Schema({
  initial: {
    mobile: { type: String, required: true },
    email: { type: String, required: true, lowercase: true },
    name: { type: String, required: true },
    fatherName: { type: String, required: true }
  },
  status: { type: String, enum: ["LINK_GENERATED", "IN_PROGRESS", "SUBMITTED", "UNDER_REVIEW", "CORRECTION_REQUIRED", "VERIFIED", "REJECTED", "OFFER_GENERATED", "OFFER_ACCEPTED", "OFFER_ON_HOLD", "OFFER_REJECTED", "JOINED"], default: "LINK_GENERATED" },
  confirmedInitial: { type: Boolean, default: false },
  sections: { type: Schema.Types.Mixed, default: {} },
  completedSteps: { type: [Number], default: [] },
  submittedAt: Date,
  verifiedAt: Date,
  hrRemarks: String,
  correctionSections: [String],
  offer: {
    title: String,
    department: String,
    designation: String,
    annualCTC: Number,
    monthlyGross: Number,
    joiningDate: Date,
    terms: String,
    generatedAt: Date,
    response: { type: String, enum: ["ACCEPTED", "HOLD", "REJECTED"] },
    respondedAt: Date
  },
  createdBy: { type: Schema.Types.ObjectId, ref: "User", required: true }
}, { timestamps: true });

const inviteSchema = new Schema({
  candidate: { type: Schema.Types.ObjectId, ref: "Candidate", required: true, unique: true },
  tokenHash: { type: String, required: true, unique: true },
  expiresAt: { type: Date, required: true },
  revokedAt: Date,
  lastOpenedAt: Date
}, { timestamps: true });

const documentSchema = new Schema({
  candidate: { type: Schema.Types.ObjectId, ref: "Candidate", required: true },
  originalName: String,
  storedName: String,
  mimeType: String,
  size: Number,
  category: String,
  verificationStatus: { type: String, enum: ["PENDING", "VERIFIED", "INVALID"], default: "PENDING" },
  remarks: String
}, { timestamps: true });

const auditSchema = new Schema({
  actor: { type: Schema.Types.ObjectId, ref: "User" },
  candidate: { type: Schema.Types.ObjectId, ref: "Candidate" },
  action: String,
  details: Schema.Types.Mixed,
  ip: String
}, { timestamps: true });

export const User = model("User", userSchema);
export const Candidate = model("Candidate", candidateSchema);
export const Invite = model("Invite", inviteSchema);
export const CandidateDocument = model("CandidateDocument", documentSchema);
export const AuditLog = model("AuditLog", auditSchema);
