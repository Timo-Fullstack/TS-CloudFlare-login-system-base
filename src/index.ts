interface Env {
    DB: D1Database;
}

const SQL_INJECTION_PATTERNS = [
  /(\%27)|(\')|(\-\-)|(\%23)|(#)/i,
  /((\%3D)|(=))[^\n]*((\%27)|(\')|(\-\-)|(\%3B)|(;))/i,
  /\w*((\%27)|(\'))((\%6F)|o|(\%4F))((\%72)|r|(\%52))/i,
  /(union|select|insert|drop|delete|update|exec|script)/i
];

const swearWordList = "https://raw.githubusercontent.com/dsojevic/profanity-list/main/en.txt"; 

// Moderation Manager - To block sus accounts

class ModerationManager {

  public static async CheckTextForSwears(text: string) {
    const res = await fetch(swearWordList);
    const list = (await res.text())
        .split("\n")
        .map(w => w.trim().toLowerCase())
        .filter(w => w.length > 0)
        .map(w => w.replace(/\s+/g, "").replace(/-/g, "_"));

    const cleaned = text
        .toLowerCase()
        .replace(/\s+/g, "")
        .replace(/-/g, "_");

    for (const w of list) {
        if (cleaned.includes(w)) return false;
    }

    return true;
  };

  public static hasOnlyAllowedChars(text: string) {
      const cleaned = text.toLowerCase();
      const allowed = /^[a-z0-9_]+$/;

      const charLength = (text: string) => text.length;

      if ((charLength(text)) < 3) {
        return false;
      }

      if ((charLength(text)) > 16) {
        return false;
      }

      return allowed.test(cleaned);
  }

};

// Database Manager - Manages the database

class DatabaseManager {

  public static async AddAccountToDatabase(env: any, userName: string, passWord: string, reLoginKey: string) {
    return await env.DB
      .prepare("INSERT INTO Accounts (username, passwordHash, reLoginKey) VALUES (?, ?, ?)")
      .bind(userName, passWord, reLoginKey)
      .run();
  }


  public static async GetAccount(env: any, userName: string) {
    return await env.DB
      .prepare("SELECT * FROM Accounts WHERE username = ?")
      .bind(userName)
      .first();
  }


}

// Bouncer — Handles all the login validation

class Bouncer {

  static async checkForSQL(input: string) {
    return SQL_INJECTION_PATTERNS.some(pattern => pattern.test(input))
  };

  static async rateLimit(env: any, key: string, limit: number, windowSeconds: number): Promise<boolean> {
    const kvKey = `rl:${key}`;
    const current = await env.KV.get(kvKey);
    const count = current ? parseInt(current) : 0;

    if (count >= limit) return false;

    await env.KV.put(kvKey, String(count + 1), { expirationTtl: windowSeconds });
    return true;
  };

  static generateKey(): string {
    const bytes = crypto.getRandomValues(new Uint8Array(32));
    return Array.from(bytes).map(b => b.toString(16).padStart(2, "0")).join("");
  };


  static async hash(password: string): Promise<string> {
    const salt = crypto.getRandomValues(new Uint8Array(16));

    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(password),
      "PBKDF2",
      false,
      ["deriveBits"]
    );

    const hashBuffer = await crypto.subtle.deriveBits(
      { name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256" },
      key,
      256
    );

    const toHex = (buf: Uint8Array) =>
      Array.from(buf).map(b => b.toString(16).padStart(2, "0")).join("");

    return `${toHex(salt)}:${toHex(new Uint8Array(hashBuffer))}`;
  };



  static async validate(input: string, stored: string): Promise<boolean> {
    const [saltHex, storedHash] = stored.split(":");

    const salt = new Uint8Array(
      saltHex.match(/.{2}/g)!.map(b => parseInt(b, 16))
    );

    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(input),
      "PBKDF2",
      false,
      ["deriveBits"]
    );

    const hashBuffer = await crypto.subtle.deriveBits(
      { name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256" },
      key,
      256
    );

    const inputHash = Array.from(new Uint8Array(hashBuffer))
      .map(b => b.toString(16).padStart(2, "0"))
      .join("");

    return inputHash === storedHash;
  };
}

// Router — maps endpoints to handlers

class Router {


  static async route(request: Request, env: any): Promise<Response> {
    const url = new URL(request.url);

    if (request.method !== "POST") {
      return Router.error("POST requests only", 405);
    };

    switch (url.pathname) {
      case "/register": return AuthHandler.register(request, env);
      case "/login":    return AuthHandler.login(request, env);
      default:          return Router.error("Not found", 404);
    }
  };


  static error(message: string, status: number): Response {
    return new Response(JSON.stringify({ error: message }), {
      status,
      headers: { "content-type": "application/json" }
    });
  };


  static json(data: unknown, status = 200): Response {
    return new Response(JSON.stringify(data), {
      status,
      headers: { "content-type": "application/json" }
    });
  };
};

// AuthHandler — business logic per endpoint

class AuthHandler {


  static async register(request: Request, env: any): Promise<Response> {
    const body = await request.json() as { username?: string; password?: string };

    // In register
    const ip = request.headers.get("CF-Connecting-IP") ?? "unknown";
    const allowed = await Bouncer.rateLimit(env, `register:${ip}`, 3, 60);
    if (!allowed) return new Response(JSON.stringify({ error: "Too many requests" }), { status: 429 });

    let Username = body.username as string;
    Username = Username.toLowerCase();
    const Password = body.password as string;

    const HasSQLuserName = await Bouncer.checkForSQL(Username);
    const HasSQLpassword = await Bouncer.checkForSQL(Password);

    if (HasSQLuserName || HasSQLpassword) {
      return Router.error("Invalid Input", 400);
    }

    if (!Username || !Password) {
      return Router.error("Missing username or password", 400);
    };


    // Check if username already exists
    const existing = await DatabaseManager.GetAccount(env, Username);
    if (existing) {
      return Router.error("Username already taken", 409);
    };

    const NotAllowedCharacter = await ModerationManager.hasOnlyAllowedChars(Username);
    if (NotAllowedCharacter === false) {
      return Router.error("Username not allowed", 409);
    };

    const HasSwear = await ModerationManager.CheckTextForSwears(Username);
    if (HasSwear === false) {
      return Router.error("Username not allowed", 409);
    };


    // Hash password
    const hashedPassWord = await Bouncer.hash(Password);
    const reLoginKey = Bouncer.generateKey();
    const hashedReLoginKey = await Bouncer.hash(reLoginKey);


    // Save to DB
    await DatabaseManager.AddAccountToDatabase(env, Username, hashedPassWord, hashedReLoginKey);

    return Router.json({ success: true });
  };


  static async login(request: Request, env: any): Promise<Response> {
    const body = await request.json() as { username?: string; password?: string };

    const ip = request.headers.get("CF-Connecting-IP") ?? "unknown";
    const allowed = await Bouncer.rateLimit(env, `login:${ip}`, 5, 10);
    if (!allowed) return new Response(JSON.stringify({ error: "Too many requests" }), { status: 429 });

    let Username = body.username as string;
    Username = Username.toLowerCase();
    const Password = body.password as string;

    if (!Username || !Password) {
      return Router.error("Missing username or password", 400);
    };

    const account = await DatabaseManager.GetAccount(env, Username);
    if (!account) {
      return Router.error("Invalid username or password", 401);
    };

    const valid = await Bouncer.validate(Password, account.passwordHash);
    if (!valid) {
      return Router.error("Invalid username or password", 401);
    };

    return Router.json({ success: true });
  };

};

// Entry point

export default {
  async fetch(request: Request, env: any): Promise<Response> {
    // Start of the entire logic
    return Router.route(request, env);
  }
};
