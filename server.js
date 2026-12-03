import dotenv from "dotenv";
import cors from "cors";
import express from "express";
import nodemailer from "nodemailer";
import { createClient } from "@supabase/supabase-js";

dotenv.config();


const supabaseUrl = process.env.NEXT_PUBLIC_SUPABASE_URL;
const supabaseKey = process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY;
const supabaseServiceRoleKey = process.env.SUPABASE_SERVICE_ROLE_KEY;

if (!supabaseUrl || !supabaseKey) {
  throw new Error(
    "Missing NEXT_PUBLIC_SUPABASE_URL or NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY in Backend/.env",
  );
}

const app = express();
const authClient = createClient(supabaseUrl, supabaseKey, {
  auth: {
    autoRefreshToken: false,
    persistSession: false,
  },
});
const accountLookupClient = supabaseServiceRoleKey
  ? createClient(supabaseUrl, supabaseServiceRoleKey, {
    auth: {
      autoRefreshToken: false,
      persistSession: false,
    },
  })
  : null;

app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

const authenticate = async (req, res, next) => {
  const authorization = req.get("authorization") || "";
  const token = authorization.startsWith("Bearer ")
    ? authorization.slice("Bearer ".length)
    : "";

  if (!token) {
    return res.status(401).json({ success: false, message: "Sign-in required." });
  }

const supabase = createClient(supabaseUrl, supabaseKey, {
  global: {
    headers: {
      Authorization: `Bearer ${token}`,
    },
  },
  auth: {
    autoRefreshToken: false,
    persistSession: false,
  },
});

  const { data, error } = await supabase.auth.getUser(token);
  if (error || !data.user) {
    return res.status(401).json({ success: false, message: "Session expired. Sign in again." });
  }

  req.supabase = supabase;
  req.user = data.user;
  next();
};

const requireAdmin = async (req, res, next) => {
  const { data, error } = await req.supabase
    .from("admin")
    .select("email")
    .limit(1)
    .maybeSingle();

  if (error) {
    return res.status(403).json({ success: false, message: "Unable to verify admin access." });
  }
  if (!data) {
    return res.status(403).json({ success: false, message: "Admin access required." });
  }

  next();
};

const getProfile = async (supabase, email) => {
  const [adminResult, employeeResult] = await Promise.all([
    supabase
      .from("admin")
      .select("admin_name,email,phone")
      .eq("email", email)
      .maybeSingle(),
    supabase
      .from("employee")
      .select(
        "emp_id,user_id,first_name,last_name,email,mobile,department,designation,status,is_admin",
      )
      .eq("email", email)
      .maybeSingle(),
  ]);

  if (adminResult.error) throw adminResult.error;
  if (employeeResult.error) throw employeeResult.error;

  if (!adminResult.data && !employeeResult.data) {
    return null;
  }

  return {
    role: adminResult.data ? "admin" : "employee",
    email,
    name: adminResult.data?.admin_name ||
      [employeeResult.data?.first_name, employeeResult.data?.last_name]
        .filter(Boolean)
        .join(" "),
    admin: adminResult.data,
    employee: employeeResult.data,
  };
};

app.post("/api/login", async (req, res) => {
  const requestBody = req.body && typeof req.body === "object" ? req.body : {};
  const loginId = String(requestBody.loginId || "").trim();
  const password = requestBody.password;

  if (!loginId || typeof password !== "string" || !password) {
    return res.status(400).json({
      success: false,
      message: "Employee/admin ID and password are required.",
    });
  }

  if (!accountLookupClient) {
    return res.status(503).json({
      success: false,
      message: "ID-based sign-in is unavailable because the server account lookup is not configured.",
    });
  }

  let accountEmail;
  try {
    const [adminResult, employeeResult] = await Promise.all([
      accountLookupClient
        .from("admin")
        .select("email")
        .eq("admin_id", loginId)
        .maybeSingle(),
      accountLookupClient
        .from("employee")
        .select("email")
        .eq("emp_id", loginId)
        .maybeSingle(),
    ]);

    if (adminResult.error) throw adminResult.error;
    if (employeeResult.error) throw employeeResult.error;

    if (adminResult.data && employeeResult.data) {
      return res.status(409).json({
        success: false,
        message: "This ID matches multiple accounts. Contact your administrator.",
      });
    }

    accountEmail = adminResult.data?.email || employeeResult.data?.email;
  } catch (error) {
    console.error("Login ID lookup failed:", error.message);
    return res.status(500).json({
      success: false,
      message: "Unable to look up this account.",
    });
  }

  if (!accountEmail) {
    return res.status(401).json({
      success: false,
      message: "Invalid ID or password.",
    });
  }

  const { data, error } = await authClient.auth.signInWithPassword({
    email: accountEmail,
    password,
  });

  if (error || !data.session || !data.user) {
    return res.status(401).json({
      success: false,
      message: "Invalid ID or password.",
    });
  }

const userClient = createClient(supabaseUrl, supabaseKey, {
  global: {
    headers: {
      Authorization: `Bearer ${data.session.access_token}`,
    },
  },
  auth: {
    autoRefreshToken: false,
    persistSession: false,
  },
});

  try {
    const profile = await getProfile(userClient, data.user.email);
    if (!profile) {
      return res.status(403).json({
        success: false,
        message: "No employee or admin profile matches this email.",
      });
    }

    res.json({
      success: true,
      session: {
        access_token: data.session.access_token,
        refresh_token: data.session.refresh_token,
        expires_at: data.session.expires_at,
        token_type: data.session.token_type,
      },
      user: {
        id: data.user.id,
        email: data.user.email,
        role: profile.role,
        name: profile.name,
      },
    });
  } catch (error) {
    console.error("Login profile lookup failed:", error.message);
    res.status(500).json({ success: false, message: "Unable to load account profile." });
  }
});

app.get("/api/profile", authenticate, async (req, res) => {
  try {
    const profile = await getProfile(req.supabase, req.user.email);
    if (!profile) {
      return res.status(404).json({ success: false, message: "Profile not found." });
    }
    res.json(profile);
  } catch (error) {
    console.error("Profile API error:", error.message);
    res.status(500).json({ success: false, message: "Unable to load profile." });
  }
});

app.get("/api/employees", authenticate, async (req, res) => {
  const { data, error } = await req.supabase
    .from("employee")
    .select(
      "emp_id,user_id,first_name,last_name,email,mobile,alternate_mobile,gender,dob,department,designation,joining_date,salary,employee_type,leave_balance,permanent_address,temporary_address,marital_status,status,is_admin",
    )
    .order("emp_id");

  if (error) {
    console.error("Employees API error:", error.message);
    return res.status(500).json({ success: false, message: "Unable to load employees." });
  }
  res.json(data);
});

app.post("/api/employees", authenticate, requireAdmin, async (req, res) => {
  const employee = req.body;
  if (!employee.emp_id || !employee.first_name || !employee.last_name || !employee.email) {
    return res.status(400).json({
      success: false,
      message: "Employee ID, first name, last name, and email are required.",
    });
  }

  const { data, error } = await req.supabase
    .from("employee")
    .insert(employee)
    .select(
      "emp_id,user_id,first_name,last_name,email,mobile,alternate_mobile,gender,dob,department,designation,joining_date,salary,employee_type,leave_balance,permanent_address,temporary_address,marital_status,status,is_admin",
    )
    .maybeSingle();

  if (error) {
    console.error("Create employee API error:", error.message);
    return res.status(400).json({ success: false, message: error.message });
  }
  res.status(201).json(data);
});

app.patch("/api/employees/:empId", authenticate, requireAdmin, async (req, res) => {
  const { data, error } = await req.supabase
    .from("employee")
    .update(req.body)
    .eq("emp_id", req.params.empId)
    .select(
      "emp_id,user_id,first_name,last_name,email,mobile,alternate_mobile,gender,dob,department,designation,joining_date,salary,employee_type,leave_balance,permanent_address,temporary_address,marital_status,status,is_admin",
    )
    .maybeSingle();

  if (error) {
    console.error("Update employee API error:", error.message);
    return res.status(400).json({ success: false, message: error.message });
  }
  if (!data) {
    return res.status(404).json({ success: false, message: "Employee not found." });
  }
  res.json(data);
});

app.delete("/api/employees/:empId", authenticate, requireAdmin, async (req, res) => {
  const { data, error } = await req.supabase
    .from("employee")
    .delete()
    .eq("emp_id", req.params.empId)
    .select("emp_id")
    .maybeSingle();

  if (error) {
    console.error("Delete employee API error:", error.message);
    return res.status(400).json({ success: false, message: error.message });
  }
  if (!data) {
    return res.status(404).json({ success: false, message: "Employee not found." });
  }
  res.json({ success: true });
});

app.get("/api/leave-requests", authenticate, async (req, res) => {
  const { data: requests, error } = await req.supabase
    .from("apply_leave")
    .select(
      "leave_request_id,user_id,emp_id,request_type,leave_type,from_date,to_date,days,reason,status,applied_at",
    )
    .order("leave_request_id", { ascending: false });

  if (error) {
    console.error("Leave requests API error:", error.message);
    return res.status(500).json({ success: false, message: "Unable to load leave requests." });
  }

  const employeeIds = [...new Set(requests.map((request) => request.user_id).filter(Boolean))];
  let employeesByUserId = new Map();

  if (employeeIds.length) {
    const { data: employees, error: employeeError } = await req.supabase
      .from("employee")
      .select("user_id,emp_id,first_name,last_name,email")
      .in("user_id", employeeIds);

    if (employeeError) {
      console.error("Leave employee lookup error:", employeeError.message);
      return res.status(500).json({ success: false, message: "Unable to load leave request owners." });
    }

    employeesByUserId = new Map(employees.map((employee) => [employee.user_id, employee]));
  }

  res.json(
    requests.map((request) => {
      const employee = employeesByUserId.get(request.user_id);
      return {
        LeaveID: request.leave_request_id,
        EmpId: employee?.emp_id || request.emp_id || "",
        Name: employee
          ? [employee.first_name, employee.last_name].filter(Boolean).join(" ")
          : "",
        Email: employee?.email || req.user.email,
        RequestType: request.request_type,
        LeaveType: request.leave_type,
        FromDate: request.from_date,
        ToDate: request.to_date,
        Days: request.days,
        Reason: request.reason,
        Status: request.status,
        AppliedDate: request.applied_at,
      };
    }),
  );
});

app.post("/api/apply-leave", authenticate, async (req, res) => {
  const { requestType, leaveType, fromDate, toDate, days, reason } = req.body;
  if (
    !requestType ||
    !fromDate ||
    !toDate ||
    !Number.isInteger(Number(days)) ||
    Number(days) < 1 ||
    !reason
  ) {
    return res.status(400).json({ success: false, message: "Valid leave request details are required." });
  }

  const { data: employee, error: employeeError } = await req.supabase
    .from("employee")
    .select("emp_id")
    .eq("email", req.user.email)
    .maybeSingle();

  if (employeeError) {
    console.error("Leave profile lookup error:", employeeError.message);
    return res.status(500).json({ success: false, message: "Unable to load employee profile." });
  }
  if (!employee) {
    return res.status(404).json({ success: false, message: "Employee profile not found." });
  }

  const { data, error } = await req.supabase
    .from("apply_leave")
    .insert({
      user_id: req.user.id,
      emp_id: employee.emp_id,
      request_type: requestType,
      leave_type: requestType === "Leave" ? leaveType || null : null,
      from_date: fromDate,
      to_date: toDate,
      days: Number(days),
      reason,
    })
    .select("leave_request_id")
    .maybeSingle();

  if (error) {
    console.error("Apply leave API error:", error.message);
    return res.status(400).json({ success: false, message: error.message });
  }
  res.status(201).json({ success: true, leaveRequestId: data.leave_request_id });
});

app.patch(
  "/api/leave-requests/:leaveId/status",
  authenticate,
  requireAdmin,
  async (req, res) => {
    const leaveId = Number(req.params.leaveId);
    const { status } = req.body;
    if (!Number.isInteger(leaveId) || !["Approved", "Rejected"].includes(status)) {
      return res.status(400).json({
        success: false,
        message: "Valid leave request ID and Approved/Rejected status are required.",
      });
    }

    const { data, error } = await req.supabase
      .from("apply_leave")
      .update({ status })
      .eq("leave_request_id", leaveId)
      .select("leave_request_id,status")
      .maybeSingle();

    if (error) {
      console.error("Update leave status API error:", error.message);
      return res.status(400).json({ success: false, message: error.message });
    }
    if (!data) {
      return res.status(404).json({ success: false, message: "Leave request not found." });
    }
    res.json({ success: true, leaveId: data.leave_request_id, status: data.status });
  },
);

app.post("/api/resource-request", async (req, res) => {
  const { name, email, company, resourceName, consent } = req.body;

  if (!name || !email || !resourceName || !consent) {
    return res.status(400).json({ message: "Required fields are missing." });
  }

  const emailUser = process.env.EMAIL_USER;
  const emailPass = process.env.EMAIL_PASS;

  if (
    !emailUser ||
    !emailPass ||
    emailUser.includes("your.email") ||
    emailPass.includes("your_gmail")
  ) {
    console.error("Real EMAIL_USER and EMAIL_PASS are not configured in Backend/.env");
    return res.status(500).json({
      message: "Email service is not configured. Add a Gmail App Password to the backend environment.",
    });
  }

  const transporter = nodemailer.createTransport({
    service: "gmail",
    auth: {
      user: process.env.EMAIL_USER,
      pass: process.env.EMAIL_PASS,
    },
  });

  try {
    await transporter.sendMail({
      from: process.env.EMAIL_USER,
      to: "aravinth.p@dbsoltechnologies.com",
      replyTo: email,
      subject: `Guide request: ${resourceName}`,
      text: [
        `Full name: ${name}`,
        `Work email: ${email}`,
        `Company: ${company || "-"}`,
        `Resource: ${resourceName}`,
        `Consent: ${consent}`,
      ].join("\n"),
    });

    return res.json({ success: true });
  } catch (error) {
    console.error("Failed to send resource request:", error.message);
    return res.status(502).json({ message: "The email could not be sent." });
  }
});

app.post("/api/contact", async (req, res) => {
  const body = req.body && typeof req.body === "object" ? req.body : {};

  const name = typeof body.name === "string" ? body.name.trim() : "";
  const email = typeof body.email === "string" ? body.email.trim() : "";
  const company = typeof body.company === "string" ? body.company.trim() : "";
  const phone = typeof body.phone === "string" ? body.phone.trim() : "";
  const message = typeof body.message === "string" ? body.message.trim() : "";

  if (
    !name ||
    !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
    !message
  ) {
    return res.status(400).json({
      success: false,
      message: "Please provide valid contact details.",
    });
  }

  const { EMAIL_USER, EMAIL_PASS, ADMIN_EMAIL } = process.env;

  if (!EMAIL_USER || !EMAIL_PASS || !ADMIN_EMAIL) {
    console.error("Gmail configuration missing.");

    return res.status(500).json({
      success: false,
      message: "Email service is not configured.",
    });
  }

  const transporter = nodemailer.createTransport({
    service: "gmail",
    auth: {
      user: EMAIL_USER,
      pass: EMAIL_PASS,
    },
  });
  try {
    // Send alert to admin

    await transporter.sendMail({
      from: EMAIL_USER,
      to: ADMIN_EMAIL,
      replyTo: email,
      subject: "New Website Enquiry",
      text: `
New enquiry received!

Name: ${name}
Email: ${email}
Company: ${company || "-"}
Phone: ${phone || "-"}

Message:
${message}
      `,
    });

    // Auto reply to customer

    await transporter.sendMail({
      from: EMAIL_USER,
      to: email,
      subject: "Thank You for Contacting DBSol Technologies",
      text: `
Dear ${name},

Thank you for contacting DBSol Technologies.

We have received your enquiry and our team will review it shortly.

One of our consultants will contact you soon.

Regards,
DBSol Technologies
https://dbsoltechnologies.com
      `,
    });

    return res.json({
      success: true,
      message: "Email sent successfully.",
    });

  } catch (error) {
    console.error("Email send error:", error);

    return res.status(500).json({
      success: false,
      message: "Unable to send email.",
    });
  }
});
// Health Check Route
app.get("/", (req, res) => {
  res.json({
    success: true,
    message: "DBSOL Backend Running",
  });
});

// Start Server
const PORT = process.env.SERVER_PORT || 5000;

app.listen(PORT, () => {
  console.log(`✅ Server running on port ${PORT}`);
  console.log(`✅ Contact API: http://localhost:${PORT}/api/contact`);
});
