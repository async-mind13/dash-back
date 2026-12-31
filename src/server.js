import "dotenv/config";
import express from "express";
import cors from "cors";
import helmet from "helmet";
import cookieParser from "cookie-parser";
import morgan from "morgan";
import rateLimit from "express-rate-limit";
import { connectDB } from "./config/db.js";
import routes from "./routes.js";
import { notFound, errorHandler } from "./middleware/errors.js";

const app = express();
app.use(helmet());
app.use(cors({ origin: process.env.APP_URL || "http://localhost:5173", credentials: true }));
app.use(express.json({ limit: "2mb" }));
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());
if (process.env.NODE_ENV !== "test") app.use(morgan("tiny"));
app.use("/api/auth", rateLimit({ windowMs: 15 * 60 * 1000, limit: 30 }));
app.get("/api/health", (req, res) => res.json({ status: "ok", service: "nuog-onboarding-api" }));
app.use("/api", routes);
app.use(notFound);
app.use(errorHandler);
app.set("trust proxy", 1);

const port = Number(process.env.PORT || 5000);
connectDB().then(() => app.listen(port, () => console.log(`API running on http://localhost:${port}`))).catch(err => { console.error(err); process.exit(1); });
