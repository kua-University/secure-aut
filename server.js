const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const PORT = process.env.PORT || 4173;
const ROOT = __dirname;
const PUBLIC = path.join(ROOT, "public");
const DATA_DIR = path.join(ROOT, "data");
const DB_FILE = path.join(DATA_DIR, "db.json");

const defaultDb = {
  users: [
    {
      id: "usr_alex",
      fullName: "Alex Carter",
      email: "alex@secureauth.local",
      username: "alex",
      password: "Secure123!",
      phone: "+1 555 0142",
      twoFactor: true,
      role: "Security Admin",
      securityScore: 96,
    },
  ],
  sessions: [],
  auditLogs: [
    log("system", "bootstrap", "Audit store initialized", "Success"),
    log("system", "session", "SecureAuth API ready", "Success"),
  ],
};

function log(userId, eventType, message, status, ip = "127.0.0.1") {
  return {
    id: crypto.randomUUID(),
    timestamp: new Date().toISOString(),
    eventType,
    userId,
    message,
    ip,
    status,
  };
}

function ensureDb() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
  if (!fs.existsSync(DB_FILE))
    fs.writeFileSync(DB_FILE, JSON.stringify(defaultDb, null, 2));
}

function readDb() {
  ensureDb();
  return JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
}

function writeDb(db) {
  fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2));
}

function sendJson(res, status, data) {
  res.writeHead(status, {
    "Content-Type": "application/json",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Headers": "Content-Type, X-Session-Token",
    "Access-Control-Allow-Methods": "GET,POST,PUT,OPTIONS",
  });
  res.end(JSON.stringify(data));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let body = "";
    req.on("data", (chunk) => {
      body += chunk;
      if (body.length > 1_000_000) req.destroy();
    });
    req.on("end", () => {
      try {
        resolve(body ? JSON.parse(body) : {});
      } catch (error) {
        reject(error);
      }
    });
  });
}

function publicUser(user) {
  const { password, ...safe } = user;
  return safe;
}

function currentSession(req, db) {
  const token = req.headers["x-session-token"];
  if (!token) return null;
  return db.sessions.find(
    (session) => session.token === token && session.active,
  );
}

function getIp(req) {
  return req.socket.remoteAddress || "127.0.0.1";
}

async function handleApi(req, res, pathname) {
  if (req.method === "OPTIONS") return sendJson(res, 200, { ok: true });
  const db = readDb();

  if (pathname === "/api/health" && req.method === "GET") {
    return sendJson(res, 200, {
      ok: true,
      modules: ["auth", "profile", "audit"],
      storage: "data/db.json",
    });
  }

  if (pathname === "/api/register" && req.method === "POST") {
    const body = await readBody(req);
    if (!body.fullName || !body.email || !body.username || !body.password) {
      db.auditLogs.unshift(
        log(
          "anonymous",
          "register",
          "Registration rejected: missing fields",
          "Failed",
          getIp(req),
        ),
      );
      writeDb(db);
      return sendJson(res, 400, {
        error: "Please complete all required fields.",
      });
      if (body.password.length < 8) {
        db.auditLogs.unshift(
          log(
            "anonymous",
            "register",
            "Weak password rejected",
            "Failed",
            getIp(req),
          ),
        );
        writeDb(db);

        return sendJson(res, 400, {
          error: "Password must be at least 8 characters long.",
        });
      }
    }
    if (
      db.users.some(
        (user) => user.email === body.email || user.username === body.username,
      )
    ) {
      db.auditLogs.unshift(
        log(
          "anonymous",
          "register",
          "Registration rejected: account already exists",
          "Failed",
          getIp(req),
        ),
      );
      writeDb(db);
      return sendJson(res, 409, { error: "Email or username already exists." });
    }
    const user = {
      id: `usr_${crypto.randomUUID().slice(0, 8)}`,
      fullName: body.fullName,
      email: body.email,
      username: body.username,
      password: body.password,
      phone: "",
      twoFactor: Boolean(body.twoFactor),
      role: "Standard User",
      securityScore: body.password.length >= 10 ? 88 : 73,
    };
    db.users.push(user);
    db.auditLogs.unshift(
      log(
        user.id,
        "register",
        `Created account for ${user.email}`,
        "Success",
        getIp(req),
      ),
    );
    writeDb(db);
    return sendJson(res, 201, { user: publicUser(user) });
  }

  if (pathname === "/api/login" && req.method === "POST") {
    const body = await readBody(req);
    const user = db.users.find(
      (item) =>
        (item.email === body.identifier || item.username === body.identifier) &&
        item.password === body.password,
    );
    if (!user) {
      db.auditLogs.unshift(
        log(
          "anonymous",
          "login",
          `Failed login for ${body.identifier || "unknown"}`,
          "Failed",
          getIp(req),
        ),
      );
      writeDb(db);
      return sendJson(res, 401, {
        error: "Invalid username/email or password.",
      });
    }
    const session = {
      id: `ses_${crypto.randomUUID().slice(0, 8)}`,
      token: crypto.randomBytes(18).toString("hex"),
      userId: user.id,
      device: "Browser prototype",
      location: "Local workstation",
      lastActive: new Date().toISOString(),
      active: true,
    };
    db.sessions.unshift(session);
    db.auditLogs.unshift(
      log(
        user.id,
        "login",
        "New secure session started",
        "Success",
        getIp(req),
      ),
    );
    writeDb(db);
    return sendJson(res, 200, {
      token: session.token,
      user: publicUser(user),
      session,
    });
  }

  if (pathname === "/api/me" && req.method === "GET") {
    const session = currentSession(req, db);
    if (!session)
      return sendJson(res, 403, { error: "Session missing or expired." });
    const user = db.users.find((item) => item.id === session.userId);
    session.lastActive = new Date().toISOString();
    db.auditLogs.unshift(
      log(
        user.id,
        "session",
        "Profile/session data retrieved",
        "Success",
        getIp(req),
      ),
    );
    writeDb(db);
    return sendJson(res, 200, {
      user: publicUser(user),
      sessions: db.sessions.filter((item) => item.userId === user.id),
    });
  }

  if (pathname === "/api/profile" && req.method === "PUT") {
    const session = currentSession(req, db);
    if (!session)
      return sendJson(res, 403, { error: "Session missing or expired." });
    const body = await readBody(req);
    const user = db.users.find((item) => item.id === session.userId);
    user.fullName = body.fullName || user.fullName;
    user.phone = body.phone || "";
    user.twoFactor = Boolean(body.twoFactor);
    user.securityScore = user.twoFactor
      ? Math.max(user.securityScore, 96)
      : Math.min(user.securityScore, 82);
    db.auditLogs.unshift(
      log(
        user.id,
        "profile",
        "Security profile updated",
        "Success",
        getIp(req),
      ),
    );
    writeDb(db);
    return sendJson(res, 200, { user: publicUser(user) });
  }

  if (pathname === "/api/audit-logs" && req.method === "GET") {
    const session = currentSession(req, db);
    if (!session) {
      db.auditLogs.unshift(
        log(
          "anonymous",
          "audit",
          "Audit log access denied",
          "Failed",
          getIp(req),
        ),
      );
      writeDb(db);
      return sendJson(res, 403, {
        error: "You do not have permission to view this resource.",
      });
    }
    const user = db.users.find((item) => item.id === session.userId);
    db.auditLogs.unshift(
      log(user.id, "audit", "Audit logs retrieved", "Success", getIp(req)),
    );
    writeDb(db);
    return sendJson(res, 200, { logs: db.auditLogs.slice(0, 40) });
  }

  if (pathname === "/api/logout" && req.method === "POST") {
    const session = currentSession(req, db);
    if (!session)
      return sendJson(res, 403, { error: "Session already expired." });
    session.active = false;
    session.lastActive = new Date().toISOString();
    db.auditLogs.unshift(
      log(session.userId, "logout", "User logged out", "Success", getIp(req)),
    );
    writeDb(db);
    return sendJson(res, 200, { ok: true });
  }

  return sendJson(res, 404, { error: "API route not found." });
}

function serveStatic(req, res, pathname) {
  const filePath =
    pathname === "/"
      ? path.join(PUBLIC, "index.html")
      : path.join(PUBLIC, pathname);
  if (!filePath.startsWith(PUBLIC)) {
    res.writeHead(403);
    return res.end("Forbidden");
  }
  fs.readFile(filePath, (error, data) => {
    if (error) {
      res.writeHead(404);
      return res.end("Not found");
    }
    const ext = path.extname(filePath);
    const types = {
      ".html": "text/html",
      ".css": "text/css",
      ".js": "application/javascript",
      ".json": "application/json",
      ".png": "image/png",
      ".jpg": "image/jpeg",
      ".svg": "image/svg+xml",
    };
    res.writeHead(200, {
      "Content-Type": types[ext] || "application/octet-stream",
    });
    res.end(data);
  });
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, `http://${req.headers.host}`);
    if (url.pathname.startsWith("/api/"))
      return await handleApi(req, res, url.pathname);
    return serveStatic(req, res, url.pathname);
  } catch (error) {
    return sendJson(res, 500, { error: error.message });
  }
});

ensureDb();
server.listen(PORT, () => {
  console.log(`SecureAuth prototype running at http://localhost:${PORT}`);
});
