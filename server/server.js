require("dotenv").config();
const express = require("express");
const mongoose = require("mongoose");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const fs = require("fs");
const path = require("path");
const User = require("./models/User");

const app = express();
const uploadsDir = process.env.UPLOADS_DIR || path.join(__dirname, "uploads");
const clientBuildDir = path.join(__dirname, "..", "client", "build");

fs.mkdirSync(uploadsDir, { recursive: true });

const allowedOrigins = (process.env.CLIENT_ORIGIN || "")
  .split(",")
  .map((origin) => origin.trim())
  .filter(Boolean);

const ensureAdminUser = async () => {
  const email = "admin@gmail.com";
  const existing = await User.findOne({ email });
  if (existing) return;

  const hashedPassword = await bcrypt.hash("123", 10);
  await User.create({
    name: "Admin",
    email,
    password: hashedPassword,
    roles: ["ADMIN"],
  });
  console.log("Default admin user created:", email);
};

const getMongoUriHint = (uri) => {
  if (!uri) {
    return "MONGO_URI is missing. Set it in server/.env or your deployment environment.";
  }

  const connectionTarget = uri.replace(/^mongodb(\+srv)?:\/\//, "").split("/")[0];
  const atCount = (connectionTarget.match(/@/g) || []).length;

  if (atCount > 1) {
    return "MONGO_URI appears to contain an unescaped '@' in the username or password. URL-encode special characters, for example '@' as '%40'.";
  }

  return null;
};

const getDbStatus = () => {
  const states = {
    0: "disconnected",
    1: "connected",
    2: "connecting",
    3: "disconnecting",
  };

  const readyState = mongoose.connection.readyState;
  return {
    ok: readyState === 1,
    state: states[readyState] || "unknown",
  };
};

/* Middleware */
app.use(
  cors({
    origin(origin, callback) {
      if (!origin || allowedOrigins.length === 0 || allowedOrigins.includes(origin)) {
        return callback(null, true);
      }

      return callback(new Error("Origin not allowed by CORS"));
    },
  })
);
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use("/uploads", express.static(uploadsDir));

/* Routes */
app.get("/api/health", (req, res) => {
  const dbStatus = getDbStatus();
  res.status(dbStatus.ok ? 200 : 503).json(dbStatus);
});
app.use("/api/auth", require("./routes/authRoutes"));
app.use("/api/student", require("./routes/projectRoutes"));
app.use("/api/faculty", require("./routes/facultyRoutes"));
app.use("/api/admin", require("./routes/adminRoutes"));
app.use("/api/notifications", require("./routes/notificationRoutes"));
app.use("/api/reports", require("./routes/reportRoutes"));

if (fs.existsSync(clientBuildDir)) {
  app.use(express.static(clientBuildDir));

  app.get(/^(?!\/api|\/uploads).*/, (req, res) => {
    res.sendFile(path.join(clientBuildDir, "index.html"));
  });
}

const PORT = process.env.PORT || 4000;

const startServer = async () => {
  try {
    await mongoose.connect(process.env.MONGO_URI);
    console.log("MongoDB Connected");
    await ensureAdminUser();

    app.listen(PORT, () =>
      console.log(`Server running on http://localhost:${PORT}`)
    );
  } catch (err) {
    console.error("MongoDB connection error:", err);

    const mongoUriHint = getMongoUriHint(process.env.MONGO_URI);
    if (mongoUriHint) {
      console.error(mongoUriHint);
    }

    process.exit(1);
  }
};

startServer();
