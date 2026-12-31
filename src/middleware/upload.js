import multer from "multer";
import path from "path";
import fs from "fs";
import crypto from "crypto";

const dir = path.resolve(process.env.UPLOAD_DIR || "./private_uploads");
fs.mkdirSync(dir, { recursive: true });
const allowed = new Set(["application/pdf", "image/jpeg", "image/png"]);
const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, dir),
  filename: (req, file, cb) => cb(null, `${crypto.randomUUID()}${path.extname(file.originalname).toLowerCase()}`)
});
export const upload = multer({
  storage,
  limits: { fileSize: Number(process.env.MAX_FILE_SIZE_MB || 8) * 1024 * 1024, files: 1 },
  fileFilter: (req, file, cb) => allowed.has(file.mimetype) ? cb(null, true) : cb(new Error("Only PDF, JPG and PNG files are allowed"))
});
export { dir as uploadDir };
