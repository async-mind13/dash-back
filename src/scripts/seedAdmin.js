import "dotenv/config";
import mongoose from "mongoose";
import bcrypt from "bcryptjs";
import { User } from "../models.js";
import { connectDB } from "../config/db.js";

await connectDB();
const email = process.env.SEED_ADMIN_EMAIL;
const password = process.env.SEED_ADMIN_PASSWORD;
if (!email || !password || password.length < 12) throw new Error("Set SEED_ADMIN_EMAIL and a 12+ character SEED_ADMIN_PASSWORD in .env");
const existing = await User.findOne({ email: email.toLowerCase() });
if (existing) {
  console.log("Admin already exists:", email);
} else {
  await User.create({ name: process.env.SEED_ADMIN_NAME || "Super Admin", email: email.toLowerCase(), passwordHash: await bcrypt.hash(password, 12), role: "SUPER_ADMIN" });
  console.log("Super Admin created:", email);
}
await mongoose.disconnect();
