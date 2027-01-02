

const { initializeApp, getApps, cert } = require("firebase-admin/app");
const { getDatabase } = require("firebase-admin/database");
const crypto = require("node:crypto");

function db() {
  const missing = [];
  if (!process.env.FIREBASE_DATABASE_URL) missing.push("FIREBASE_DATABASE_URL");
  if (!process.env.FIREBASE_SERVICE_ACCOUNT) missing.push("FIREBASE_SERVICE_ACCOUNT");

  if (!missing.length && !getApps().length) {
    let serviceAccount;
    try {
      serviceAccount = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT);
    } catch {
      throw new Error("FIREBASE_SERVICE_ACCOUNT is not valid JSON.");
    }

    if (serviceAccount.private_key) {
      serviceAccount.private_key = serviceAccount.private_key.replace(/\\n/g, "\n");
    }

    initializeApp({
      credential: cert(serviceAccount),
      databaseURL: process.env.FIREBASE_DATABASE_URL
    });
  }

  if (missing.length) {
    throw new Error("Missing server settings: " + missing.join(", "));
  }

  return getDatabase();
}

function response(statusCode, body) {
  return {
    statusCode,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff"
    },
    body: JSON.stringify(body)
  };
}

function clean(value, max = 200) {
  return typeof value === "string" ? value.trim().slice(0, max) : "";
}

function adminSecret() {
  return process.env.CREATOR_ADMIN_PASSWORD || "";
}

function sessionSecret() {
  return process.env.CREATOR_SESSION_SECRET || "";
}

function encryptionKey() {
  const value = process.env.CREATOR_ENCRYPTION_KEY || "";

  if (!/^[a-f0-9]{64}$/i.test(value)) {
    throw new Error("CREATOR_ENCRYPTION_KEY must be 64 hexadecimal characters.");
  }

  return Buffer.from(value, "hex");
}

function encrypt(text) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", encryptionKey(), iv);

  const encrypted = Buffer.concat([
    cipher.update(text, "utf8"),
    cipher.final()
  ]);

  return {
    iv: iv.toString("base64"),
    tag: cipher.getAuthTag().toString("base64"),
    data: encrypted.toString("base64")
  };
}

function sign(payload) {
  return crypto
    .createHmac("sha256", sessionSecret())
    .update(payload)
    .digest("base64url");
}

function makeToken() {
  const payload = Buffer.from(
    JSON.stringify({ exp: Date.now() + 4 * 60 * 60 * 1000 })
  ).toString("base64url");

  return payload + "." + sign(payload);
}

function validToken(event) {
  if (!sessionSecret()) return false;

  const auth =
    event.headers?.authorization ||
    event.headers?.Authorization ||
    "";

  const parts = auth.startsWith("Bearer ")
    ? auth.slice(7).split(".")
    : [];

  if (parts.length !== 2) return false;

  const expected = Buffer.from(sign(parts[0]));
  const actual = Buffer.from(parts[1]);

  if (
    expected.length !== actual.length ||
    !crypto.timingSafeEqual(expected, actual)
  ) {
    return false;
  }

  try {
    return JSON.parse(
      Buffer.from(parts[0], "base64url").toString()
    ).exp > Date.now();
  } catch {
    return false;
  }
}

function safeEqual(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));

  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

function normalizeUrl(value) {
  const raw = clean(value, 500);

  if (!raw) return "";

  let parsed;

  try {
    parsed = new URL(raw);
  } catch {
    throw new Error("Please enter a complete website URL starting with https://");
  }

  if (!["https:", "http:"].includes(parsed.protocol) || !parsed.hostname) {
    throw new Error("Please enter a valid http or https website URL.");
  }

  return parsed.toString();
}

function validId(value) {
  return typeof value === "string" &&
    /^[A-Za-z0-9_-]{8,80}$/.test(value);
}

function publicRecord(x) {
  return {
    id: x.id,
    family: x.family,
    keyword: x.keyword,
    children: Array.isArray(x.children) ? x.children : [],
    createdAt: Number(x.createdAt) || 0,
    completed: !!x.completed,
    completedAt: Number(x.completedAt) || null,
    websiteUrl: x.websiteUrl || ""
  };
}

exports.handler = async event => {
  if (event.httpMethod === "OPTIONS") {
    return {
      statusCode: 204,
      headers: {
        "access-control-allow-origin": "*",
        "access-control-allow-headers": "content-type,authorization",
        "access-control-allow-methods": "GET,POST"
      },
      body: ""
    };
  }

  if (!["GET", "POST"].includes(event.httpMethod)) {
    return response(405, { error: "Method not allowed" });
  }

  try {
    if (event.httpMethod === "POST") {
      let body;

      try {
        body = JSON.parse(event.body || "{}");
      } catch {
        return response(400, { error: "Invalid request." });
      }

      // NEW FAMILY REGISTRATION
      if (body.action === "submit") {
        const family = clean(body.family, 50);
        const keyword = clean(body.keyword, 45).toLowerCase();
        const password =
          typeof body.password === "string" ? body.password : "";

        const children = Array.isArray(body.children)
          ? body.children.slice(0, 10).map(c => ({
              name: clean(c?.name, 40),
              emoji: clean(c?.emoji, 8) || "🎁"
            })).filter(c => c.name)
          : [];

        if (
          !family ||
          !/^[a-z0-9-]{3,45}$/.test(keyword) ||
          children.length < 1 ||
          password.length < 12 ||
          password.length > 200
        ) {
          return response(400, {
            error: "Please check the family name, keyword, children and password. The password must be at least 12 characters."
          });
        }

        if (
          new Set(children.map(c => c.name.toLowerCase())).size !==
          children.length
        ) {
          return response(400, {
            error: "Each child needs a different name."
          });
        }

        const ref = db().ref("creatorSubmissions");
        const key = ref.push().key;

        const record = {
          id: key,
          family,
          keyword,
          children,
          passwordEncrypted: encrypt(password),
          createdAt: Date.now(),
          completed: false,
          completedAt: null,
          websiteUrl: ""
        };

        const keywordRef = ref.child("keywordIndex").child(keyword);

        const tx = await keywordRef.transaction(current =>
          current ? undefined : key
        );

        if (!tx.committed) {
          return response(409, {
            error: "That family keyword has already been submitted. Please choose another."
          });
        }

        try {
          await ref.child("items").child(key).set(record);
        } catch (err) {
          await keywordRef.remove();
          throw err;
        }

        return response(200, {
          ok: true,
          id: key
        });
      }

      // MANAGEMENT LOGIN
      if (body.action === "login") {
        if (!adminSecret() || !sessionSecret()) {
          throw new Error("Management password or session secret is not configured.");
        }

        if (!safeEqual(clean(body.password, 300), adminSecret())) {
          return response(401, {
            error: "The management password is not correct."
          });
        }

        return response(200, {
          token: makeToken()
        });
      }

      // ALL OTHER POST ACTIONS REQUIRE ADMIN LOGIN
      if (!validToken(event)) {
        return response(401, {
          error: "Please sign in to management again."
        });
      }

      const id = clean(body.id, 100);

      if (!validId(id)) {
        return response(400, {
          error: "Invalid registration ID."
        });
      }

      const itemRef = db().ref("creatorSubmissions/items/" + id);
      const snap = await itemRef.get();

      if (!snap.exists()) {
        return response(404, {
          error: "That family registration could not be found."
        });
      }

      // UPDATE FAMILY DETAILS
      if (body.action === "update") {
        const patch = {};

        if (Object.prototype.hasOwnProperty.call(body, "websiteUrl")) {
          try {
            patch.websiteUrl = normalizeUrl(body.websiteUrl);
          } catch (err) {
            return response(400, { error: err.message });
          }
        }

        if (Object.prototype.hasOwnProperty.call(body, "completed")) {
          if (typeof body.completed !== "boolean") {
            return response(400, {
              error: "Completion status must be true or false."
            });
          }

          patch.completed = body.completed;
          patch.completedAt = body.completed
            ? (snap.val().completedAt || Date.now())
            : null;
        }

        if (!Object.keys(patch).length) {
          return response(400, {
            error: "There are no changes to save."
          });
        }

        await itemRef.update(patch);

        return response(200, { ok: true });
      }

      // DELETE FAMILY REGISTRATION
      if (body.action === "delete") {
        const record = snap.val();

        await itemRef.remove();

        if (record.keyword) {
          await db()
            .ref("creatorSubmissions/keywordIndex/" + record.keyword)
            .transaction(current => current === id ? null : current);
        }

        return response(200, { ok: true });
      }

      return response(400, {
        error: "Unknown action."
      });
    }

    // LOAD MANAGEMENT DASHBOARD DATA
    if (!validToken(event)) {
      return response(401, {
        error: "Please sign in to management again."
      });
    }

    const snap = await db()
      .ref("creatorSubmissions/items")
      .get();

    const raw = snap.val() || {};

    const submissions = Object.values(raw)
      .filter(x => x && x.id)
      .map(publicRecord)
      .sort((a, b) => b.createdAt - a.createdAt)
      .slice(0, 500);

    return response(200, { submissions });

  } catch (err) {
    console.error(
      "creator function error:",
      err?.message || err
    );

    return response(500, {
      error: "The live server could not complete the request. Please check the Creator server configuration."
    });
  }
};
