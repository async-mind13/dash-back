import jwt from "jsonwebtoken";
import { User } from "../models.js";

export async function requireAuth(req, res, next) {
  try {
    const token = req.cookies.accessToken || (req.headers.authorization || "").replace(/^Bearer /, "");
    if (!token) return res.status(401).json({ message: "Authentication required" });
    const payload = jwt.verify(token, process.env.JWT_ACCESS_SECRET);
    const user = await User.findById(payload.sub).select("-passwordHash");
    if (!user || !user.active) return res.status(401).json({ message: "Account unavailable" });
    req.user = user;
    next();
  } catch {
    return res.status(401).json({ message: "Session invalid or expired" });
  }
}

export const allowRoles = (...roles) => (req, res, next) => {
  if (!req.user || !roles.includes(req.user.role)) return res.status(403).json({ message: "You do not have permission" });
  next();
};
