const mongoose = require("mongoose");
const User = require("../models/User");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { OAuth2Client } = require("google-auth-library");
const Notification = require("../models/Notification");
const EnrollmentRequest = require("../models/EnrollmentRequest");
const {
  finalizeApprovedEnrollmentRequest,
} = require("../services/enrollmentRequestService");

const googleClient = new OAuth2Client(process.env.GOOGLE_CLIENT_ID);

const STUDENT_EMAIL_REGEX = /^[a-z0-9]+(?:\.[a-z]{2}\d{2})$/i;
const FACULTY_EMAIL_REGEX = /^[a-z0-9]+$/i;

const normalizeRoles = (roles) => {
  if (Array.isArray(roles)) return roles.filter(Boolean);
  if (!roles) return [];
  return [roles];
};

const isDatabaseUnavailableError = (err) =>
  err?.name === "MongooseServerSelectionError" ||
  err?.name === "MongoServerSelectionError" ||
  /buffering timed out/i.test(err?.message || "");

const classifyBitsathyEmail = (rawEmail) => {
  const email = String(rawEmail || "").trim().toLowerCase();
  const [localPart, domain] = email.split("@");

  if (!localPart || domain !== "bitsathy.ac.in") {
    return {
      ok: false,
      message: "Only @bitsathy.ac.in email addresses are allowed",
    };
  }

  if (STUDENT_EMAIL_REGEX.test(localPart)) {
    return { ok: true, type: "STUDENT", email };
  }

  if (FACULTY_EMAIL_REGEX.test(localPart)) {
    return { ok: true, type: "FACULTY", email };
  }

  return {
    ok: false,
    message:
      "Email format invalid. Student: name.deptyear@bitsathy.ac.in, Faculty: name@bitsathy.ac.in",
  };
};

const buildAuthResponse = (user) => {
  const token = jwt.sign(
    { id: user._id, roles: user.roles },
    process.env.JWT_SECRET,
    { expiresIn: process.env.JWT_EXPIRE }
  );

  return {
    message: "Login successful",
    token,
    roles: user.roles,
    userId: user._id,
    name: user.name,
  };
};

const buildGoogleProfile = async (credential) => {
  if (!process.env.GOOGLE_CLIENT_ID) {
    return {
      ok: false,
      code: 500,
      message: "Google login is not configured on server",
    };
  }

  if (!credential) {
    return {
      ok: false,
      code: 400,
      message: "Missing Google credential",
    };
  }

  const ticket = await googleClient.verifyIdToken({
    idToken: credential,
    audience: process.env.GOOGLE_CLIENT_ID,
  });
  const payload = ticket.getPayload();

  if (!payload?.email || !payload?.email_verified) {
    return {
      ok: false,
      code: 401,
      message: "Google email is not verified",
    };
  }

  const parsedEmail = classifyBitsathyEmail(payload.email);
  if (!parsedEmail.ok) {
    return {
      ok: false,
      code: 403,
      message: parsedEmail.message,
    };
  }

  return {
    ok: true,
    payload,
    parsedEmail,
    displayName: payload.name || parsedEmail.email.split("@")[0],
  };
};

const notifyEnrollmentRequest = async (requestDoc) => {
  const admins = await User.find({ roles: "ADMIN" }).select("_id");
  const recipientIds = new Set(admins.map((admin) => String(admin._id)));

  if (requestDoc.role === "STUDENT" && requestDoc.faculty) {
    recipientIds.add(String(requestDoc.faculty));
  }

  if (recipientIds.size === 0) return;

  const message =
    requestDoc.role === "STUDENT"
      ? `New student enrollment request: ${requestDoc.name} (${requestDoc.email}) selected a faculty and is awaiting approval.`
      : `New faculty Google access request: ${requestDoc.name} (${requestDoc.email}) is awaiting admin approval.`;
  await Notification.insertMany(
    Array.from(recipientIds).map((userId) => ({
      user: userId,
      message,
    }))
  );
};

/* REGISTER */
exports.register = async (req, res) => {
  try {
    const { name, email, password, roles, facultyId } = req.body;
    const normalizedRoles = normalizeRoles(roles);
    const parsedEmail = classifyBitsathyEmail(email);

    if (!name || !email || !password || normalizedRoles.length === 0) {
      return res.status(400).json({ message: "All fields required" });
    }

    if (normalizedRoles.includes("ADMIN")) {
      return res.status(403).json({ message: "Admin cannot register" });
    }

    if (normalizedRoles.includes("STUDENT") && !facultyId) {
      return res.status(400).json({ message: "Please select a faculty" });
    }

    if (!parsedEmail.ok) {
      return res.status(400).json({ message: parsedEmail.message });
    }

    if (normalizedRoles.includes("STUDENT") && parsedEmail.type !== "STUDENT") {
      return res.status(400).json({
        message:
          "Student email should be in this format: name.deptyear@bitsathy.ac.in",
      });
    }

    if (normalizedRoles.includes("FACULTY") && parsedEmail.type !== "FACULTY") {
      return res.status(400).json({
        message:
          "Faculty email should be in this format: name@bitsathy.ac.in",
      });
    }

    let assignedFaculty;
    if (normalizedRoles.includes("STUDENT")) {
      if (!mongoose.Types.ObjectId.isValid(facultyId)) {
        return res.status(400).json({ message: "Selected faculty is invalid" });
      }

      assignedFaculty = await User.findOne({
        _id: facultyId,
        roles: "FACULTY",
      }).select("_id");

      if (!assignedFaculty) {
        return res.status(400).json({ message: "Selected faculty not found" });
      }
    }

    const exists = await User.findOne({ email: parsedEmail.email });
    if (exists) {
      return res.status(400).json({ message: "User already exists" });
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    await User.create({
      name,
      email: parsedEmail.email,
      password: hashedPassword,
      roles: normalizedRoles,
      assignedFaculty: assignedFaculty?._id,
    });

    res.status(201).json({ message: "Registration successful" });
  } catch (err) {
    console.error("Register error:", err);

    if (err?.code === 11000) {
      return res.status(400).json({ message: "User already exists" });
    }

    if (err?.name === "ValidationError" || err?.name === "CastError") {
      return res.status(400).json({ message: "Invalid registration data" });
    }

    if (isDatabaseUnavailableError(err)) {
      return res
        .status(503)
        .json({ message: "Database unavailable. Please try again shortly." });
    }

    res.status(500).json({ message: "Server error" });
  }
};

/* LOGIN */
exports.login = async (req, res) => {
  try {
    const { email, password, role } = req.body;
    const normalizedEmail = String(email || "").trim().toLowerCase();

    const user = await User.findOne({ email: normalizedEmail });
    if (!user) {
      return res.status(401).json({ message: "Invalid email or password" });
    }

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
      return res.status(401).json({ message: "Invalid email or password" });
    }

    // Optional role check (only enforced if client sends role)
    if (role && !user.roles.includes(role)) {
      return res.status(403).json({ message: `Not a ${role} account` });
    }

    res.json(buildAuthResponse(user));
  } catch (err) {
    res.status(500).json({ message: "Server error" });
  }
};

/* GOOGLE LOGIN */
exports.googleLogin = async (req, res) => {
  try {
    const { credential } = req.body;
    const googleProfile = await buildGoogleProfile(credential);
    if (!googleProfile.ok) {
      return res.status(googleProfile.code).json({ message: googleProfile.message });
    }

    const { parsedEmail, displayName } = googleProfile;

    const user = await User.findOne({ email: parsedEmail.email });
    let authUser = user;

    if (!authUser && parsedEmail.type === "STUDENT") {
      const enrollmentRequest = await EnrollmentRequest.findOne({
        email: parsedEmail.email,
      }).populate("faculty", "name");

      if (!enrollmentRequest) {
        return res.status(409).json({
          message: "Select your faculty to submit an enrollment request",
          needsFacultySelection: true,
          profile: {
            name: displayName,
            email: parsedEmail.email,
            role: "STUDENT",
          },
        });
      }

      if (enrollmentRequest.overallStatus === "PENDING") {
        return res.status(403).json({
          message: `Enrollment request pending approval from admin and ${enrollmentRequest.faculty?.name || "the selected faculty"}.`,
          pendingApproval: true,
          request: {
            facultyName: enrollmentRequest.faculty?.name || "",
            adminStatus: enrollmentRequest.adminStatus,
            facultyStatus: enrollmentRequest.facultyStatus,
          },
        });
      }

      if (enrollmentRequest.overallStatus === "REJECTED") {
        return res.status(409).json({
          message: "Previous enrollment request was rejected. Submit a new request.",
          needsFacultySelection: true,
          canResubmit: true,
          profile: {
            name: displayName,
            email: parsedEmail.email,
            role: "STUDENT",
          },
        });
      }

      const finalization = await finalizeApprovedEnrollmentRequest(enrollmentRequest);
      authUser = finalization.user;
    }

    if (!authUser && parsedEmail.type === "FACULTY") {
      const facultyRequest = await EnrollmentRequest.findOne({
        email: parsedEmail.email,
      });

      if (!facultyRequest) {
        return res.status(409).json({
          message: "Submit a faculty access request to admin before using Google sign in",
          needsApprovalRequest: true,
          profile: {
            name: displayName,
            email: parsedEmail.email,
            role: "FACULTY",
          },
        });
      }

      if (facultyRequest.overallStatus === "PENDING") {
        return res.status(403).json({
          message: "Faculty access request pending admin approval.",
          pendingApproval: true,
          request: {
            adminStatus: facultyRequest.adminStatus,
          },
        });
      }

      if (facultyRequest.overallStatus === "REJECTED") {
        return res.status(409).json({
          message: "Previous faculty access request was rejected. Submit a new request.",
          needsApprovalRequest: true,
          canResubmit: true,
          profile: {
            name: displayName,
            email: parsedEmail.email,
            role: "FACULTY",
          },
        });
      }

      const finalization = await finalizeApprovedEnrollmentRequest(facultyRequest);
      authUser = finalization.user;
    }

    if (parsedEmail.type === "STUDENT" && !authUser.roles.includes("STUDENT")) {
      return res
        .status(403)
        .json({ message: "Email format indicates student but role mismatch" });
    }

    if (parsedEmail.type === "FACULTY" && !authUser.roles.includes("FACULTY")) {
      return res
        .status(403)
        .json({ message: "Email format indicates faculty but role mismatch" });
    }

    if (
      !authUser.roles.includes("STUDENT") &&
      !authUser.roles.includes("FACULTY")
    ) {
      return res
        .status(403)
        .json({ message: "Google login is only available for student/faculty" });
    }

    res.json(buildAuthResponse(authUser));
  } catch (err) {
    console.error("Google login error:", err);
    res.status(500).json({ message: "Server error" });
  }
};

/* GOOGLE ACCESS REQUEST */
exports.googleEnrollmentRequest = async (req, res) => {
  try {
    const { credential, facultyId } = req.body;
    const googleProfile = await buildGoogleProfile(credential);
    if (!googleProfile.ok) {
      return res.status(googleProfile.code).json({ message: googleProfile.message });
    }

    const { parsedEmail, displayName } = googleProfile;

    const user = await User.findOne({ email: parsedEmail.email });
    if (user) {
      return res
        .status(400)
        .json({ message: "Account already exists. Use Google sign in." });
    }

    let faculty = null;
    if (parsedEmail.type === "STUDENT") {
      if (!facultyId) {
        return res.status(400).json({ message: "Please select a faculty" });
      }

      faculty = await User.findOne({ _id: facultyId, roles: "FACULTY" }).select("_id");
      if (!faculty) {
        return res.status(400).json({ message: "Selected faculty not found" });
      }
    }

    let requestDoc = await EnrollmentRequest.findOne({ email: parsedEmail.email });
    if (requestDoc && requestDoc.overallStatus === "PENDING") {
      return res.status(409).json({
        message: "Access request already pending approval",
      });
    }

    if (requestDoc) {
      requestDoc.name = displayName;
      requestDoc.role = parsedEmail.type;
      requestDoc.faculty = parsedEmail.type === "STUDENT" ? facultyId : null;
      requestDoc.source = "GOOGLE";
      requestDoc.adminStatus = "PENDING";
      requestDoc.facultyStatus =
        parsedEmail.type === "STUDENT" ? "PENDING" : "APPROVED";
      requestDoc.overallStatus = "PENDING";
      requestDoc.adminReviewer = null;
      requestDoc.facultyReviewer = null;
      requestDoc.adminReviewedAt = null;
      requestDoc.facultyReviewedAt = null;
      requestDoc.createdUser = null;
      await requestDoc.save();
    } else {
      requestDoc = await EnrollmentRequest.create({
        name: displayName,
        email: parsedEmail.email,
        role: parsedEmail.type,
        faculty: parsedEmail.type === "STUDENT" ? facultyId : null,
        source: "GOOGLE",
        facultyStatus: parsedEmail.type === "STUDENT" ? "PENDING" : "APPROVED",
      });
    }

    await notifyEnrollmentRequest(requestDoc);

    res.status(201).json({
      message:
        parsedEmail.type === "STUDENT"
          ? "Student access request sent to admin and selected faculty. Google login will work after both approvals."
          : "Faculty access request sent to admin. Google login will work after admin approval.",
    });
  } catch (err) {
    console.error("Google access request error:", err);
    res.status(500).json({ message: "Server error" });
  }
};

/* GOOGLE CLIENT CONFIG */
exports.getGoogleConfig = async (req, res) => {
  res.json({
    enabled: Boolean(process.env.GOOGLE_CLIENT_ID),
    clientId: process.env.GOOGLE_CLIENT_ID || "",
    hostedDomain: "bitsathy.ac.in",
  });
};

/* FACULTY LIST (for registration dropdown) */
exports.getFacultyList = async (req, res) => {
  try {
    const faculty = await User.find({ roles: "FACULTY" }).select("name email");
    res.json(faculty);
  } catch (err) {
    res.status(500).json({ message: "Server error" });
  }
};
