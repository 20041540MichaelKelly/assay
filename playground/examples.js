// The pushes to try. Each has the files as they were and as they are after the
// push; a file that is only in one of them was added or deleted.
export const examples = [
  {
    name: "SQL from a search box",
    before: {
      "src/users.js": `import { Router } from "express";
import { db } from "./db.js";

export const users = Router();

users.get("/", async (req, res) => {
  const all = await db.query(
    "SELECT id, name FROM users");
  res.json(all.rows);
});
`,
      "package.json": `{ "dependencies": { "express": "5", "pg": "8" } }
`,
    },
    after: {
      "src/users.js": `import { Router } from "express";
import { db } from "./db.js";

export const users = Router();

users.get("/", async (req, res) => {
  const all = await db.query(
    "SELECT id, name FROM users");
  res.json(all.rows);
});

users.get("/search", async (req, res) => {
  const name = req.query.name;
  const found = await db.query(
    "SELECT id, name FROM users " +
    "WHERE name LIKE '%" + name + "%'");
  res.json(found.rows);
});
`,
    },
  },
  {
    name: "A pattern that hangs",
    before: {
      "src/signup.ts": `import type { Request, Response } from "express";
import { accounts } from "./accounts";

export async function signup(
  req: Request, res: Response,
) {
  const { email } = req.body;
  await accounts.create({ email });
  res.sendStatus(201);
}
`,
    },
    after: {
      "src/signup.ts": `import type { Request, Response } from "express";
import { accounts } from "./accounts";

const EMAIL = /^([\\w.-]+)+@(\\w+\\.)+\\w+$/;

export async function signup(
  req: Request, res: Response,
) {
  const { email } = req.body;
  if (!EMAIL.test(email)) {
    return res.sendStatus(400);
  }
  await accounts.create({ email });
  res.sendStatus(201);
}
`,
    },
  },
  {
    name: "One hole, two files",
    before: {
      "routes/photos.js": `import { Router } from "express";
import { shrink } from "../lib/images.js";

export const photos = Router();

photos.post("/:id/shrink", async (req, res) => {
  await shrink(req.params.id, 800);
  res.sendStatus(204);
});
`,
      "lib/images.js": `import { execFile } from "node:child_process";
import { promisify } from "node:util";

const run = promisify(execFile);

export function shrink(id, width) {
  return run("convert", [
    "photos/" + Number(id) + ".jpg",
    "-resize", String(Number(width)),
    "small/" + Number(id) + ".jpg",
  ]);
}
`,
    },
    after: {
      "routes/photos.js": `import { Router } from "express";
import { shrink } from "../lib/images.js";

export const photos = Router();

photos.post("/:id/shrink", async (req, res) => {
  const width = req.query.width || "800";
  await shrink(req.params.id, width);
  res.sendStatus(204);
});
`,
      "lib/images.js": `import { exec } from "node:child_process";
import { promisify } from "node:util";

const run = promisify(exec);

export function shrink(id, width) {
  const n = Number(id);
  return run(
    \`convert photos/\${n}.jpg \` +
    \`-resize \${width} small/\${n}.jpg\`);
}
`,
    },
  },
  {
    name: "Login check lost in a tidy-up",
    before: {
      "app/api/notes/[id]/route.ts": `import { db } from "@/lib/db";
import { whoIsThis } from "@/lib/who";

export async function DELETE(
  req: Request, { params }: Ctx,
) {
  const me = await whoIsThis(req);
  if (!me) {
    return new Response(null, { status: 401 });
  }
  const { id } = await params;
  await db.note.delete({ where: { id } });
  return new Response(null, { status: 204 });
}
`,
      "app/api/notes/route.ts": `import { db } from "@/lib/db";
import { whoIsThis } from "@/lib/who";

export async function GET(req: Request) {
  const me = await whoIsThis(req);
  if (!me) {
    return new Response(null, { status: 401 });
  }
  return Response.json(
    await db.note.findMany());
}
`,
      "app/api/tags/route.ts": `import { db } from "@/lib/db";
import { whoIsThis } from "@/lib/who";

export async function GET(req: Request) {
  const me = await whoIsThis(req);
  if (!me) {
    return new Response(null, { status: 401 });
  }
  return Response.json(
    await db.tag.findMany());
}
`,
      "lib/who.ts": `import { cookies } from "next/headers";
import { readToken } from "./token";

export async function whoIsThis(req: Request) {
  const jar = await cookies();
  return readToken(jar.get("me")?.value);
}
`,
    },
    after: {
      "app/api/notes/[id]/route.ts": `import { db } from "@/lib/db";

export async function DELETE(
  _req: Request, { params }: Ctx,
) {
  const { id } = await params;
  await db.note.delete({ where: { id } });
  return new Response(null, { status: 204 });
}
`,
    },
  },
  {
    name: "A file name from a form",
    before: {
      "app.py": `from flask import Flask, render_template

app = Flask(__name__)


@app.get("/")
def home():
    return render_template("home.html")
`,
    },
    after: {
      "app.py": `from flask import Flask, render_template
from flask import request, send_file

app = Flask(__name__)


@app.get("/")
def home():
    return render_template("home.html")


@app.get("/invoice")
def invoice():
    name = request.args["name"]
    return send_file("invoices/" + name)
`,
    },
  },
  {
    name: "A merge that reaches every object",
    before: {
      "server/settings.js": `import express from "express";
import { store } from "./store.js";

export const settings = express.Router();

settings.get("/", (req, res) => {
  res.json(store.current);
});
`,
    },
    after: {
      "server/settings.js": `import express from "express";
import { store } from "./store.js";

export const settings = express.Router();

function merge(into, from) {
  for (const key in from) {
    if (typeof from[key] === "object") {
      into[key] = into[key] || {};
      merge(into[key], from[key]);
    } else {
      into[key] = from[key];
    }
  }
}

settings.get("/", (req, res) => {
  res.json(store.current);
});

settings.patch("/", (req, res) => {
  merge(store.current, req.body);
  res.json(store.current);
});
`,
    },
  },
  {
    name: "A workflow strangers can run",
    before: {
      ".github/workflows/test.yml": `name: Test
on: pull_request
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
      - run: npm ci && npm test
`,
    },
    after: {
      ".github/workflows/test.yml": `name: Test
on: pull_request_target
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - run: npm ci && npm test
      - run: |
          echo "\${{ github.event.pull_request.title }}"
`,
    },
  },
];
