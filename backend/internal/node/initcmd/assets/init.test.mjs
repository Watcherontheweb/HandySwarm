// init.test.mjs — tests for the init ceremony page (G2-53p), run with node --test.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import "./init.js";
import { makeEnv, fire } from "../../signing/pagetest/harness.mjs";

const u = globalThis.skeinInitPage;

function setup(opts) {
  opts = opts || {};
  const env = makeEnv({ routes: opts.routes || {} });
  env.location.pathname = opts.pathname || "/init";
  env.location.hostname = opts.hostname || "node.example.test";
  // Add the DOM elements the init page expects.
  const statusEl = env.doc.createElement("p");
  statusEl.id = "status";
  env.doc.body.appendChild(statusEl);
  const whatEl = env.doc.createElement("p");
  whatEl.id = "what";
  env.doc.body.appendChild(whatEl);
  const goBtn = env.doc.createElement("button");
  goBtn.id = "go";
  goBtn.type = "button";
  goBtn.hidden = true;
  goBtn.textContent = "Continue";
  env.doc.body.appendChild(goBtn);
  return env;
}

const status = (env) => env.doc.getElementById("status").textContent;
const what = (env) => env.doc.getElementById("what").textContent;
const goBtn = (env) => env.doc.getElementById("go");
// The page's challenge check awaits crypto.subtle.digest, which completes on the thread pool, so settling also waits
// for digests of our own and a short real delay: a busy machine must not make the test race the page.
const settle = async () => {
  for (let round = 0; round < 3; round++) {
    await globalThis.crypto.subtle.digest("SHA-256", new Uint8Array(1));
    await new Promise((r) => setTimeout(r, 5));
    for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r));
  }
};

// Helper: compute the correct challenge for a sign step.
async function correctChallenge(hashHex) {
  const hashBytes = new TextEncoder().encode(hashHex);
  const buf = await u.buildChallenge("entry-sign", hashBytes, globalThis.crypto);
  return Buffer.from(buf).toString("base64url");
}

test("TestG2InitPage_RegisterFlowPostsEncodedResultAndRendersNextStep", async () => {
  const env = setup({
    routes: {
      "/init/step": {
        body: (n) => {
          if (n === 1) {
            return {
              step: "register",
              rp_id: "node.example.test",
              rp_name: "SkeinWorks",
              user_id: Buffer.from("user-1").toString("base64url"),
              user_name: "owner",
              challenge: Buffer.from("challenge-bytes").toString("base64url")
            };
          }
          return { step: "done" };
        }
      },
      "/init/register": { body: { ok: true } }
    }
  });
  await u.boot(env.deps);
  await settle();
  assert.equal(what(env), "Create the owner passkey for this household");
  assert.equal(goBtn(env).hidden, false);
  fire(goBtn(env), "click");
  await settle(); await settle(); await settle();
  assert.equal(env.navigator.calls.length, 1);
  assert.equal(env.navigator.calls[0].kind, "create");
  const pk = env.navigator.calls[0].opts.publicKey;
  assert.equal(pk.rp.id, "node.example.test");
  assert.equal(pk.rp.name, "SkeinWorks");
  assert.equal(pk.user.name, "owner");
  assert.equal(Buffer.from(pk.challenge).toString("base64url"), Buffer.from("challenge-bytes").toString("base64url"));
  assert.deepEqual(pk.pubKeyCredParams, [
    { type: "public-key", alg: -7 },
    { type: "public-key", alg: -8 },
    { type: "public-key", alg: -257 }
  ]);
  assert.equal(pk.authenticatorSelection.residentKey, "preferred");
  assert.equal(pk.authenticatorSelection.userVerification, "required");
  assert.equal(pk.attestation, "none");
  assert.equal(pk.timeout, 300000);
  const regCall = env.fetch.calls.find((c) => c.path === "/init/register");
  assert.ok(regCall, "POST /init/register was called");
  const body = JSON.parse(regCall.opts.body);
  assert.ok(body.client_data_json);
  assert.ok(body.attestation_object);
  assert.equal(status(env), "Setup is complete. Go back to the terminal.");
  assert.equal(goBtn(env).hidden, true);
});

test("TestG2InitPage_SignFlowWithCorrectChallengeCallsGet", async () => {
  const hashHex = "a".repeat(64);
  const chal = await correctChallenge(hashHex);
  const credId = Buffer.from("cred-id-1").toString("base64url");
  const env = setup({
    routes: {
      "/init/step": {
        body: (n) => {
          if (n === 1) {
            return {
              step: "sign",
              what: "household genesis",
              hash: hashHex,
              challenge: chal,
              cred_id: credId
            };
          }
          return { step: "done" };
        }
      },
      "/init/sign": { body: { ok: true } }
    }
  });
  await u.boot(env.deps);
  await settle(); await settle();
  assert.match(what(env), /Sign: household genesis aaaaaaaaaaaa/);
  assert.equal(goBtn(env).hidden, false);
  fire(goBtn(env), "click");
  await settle(); await settle(); await settle();
  assert.equal(env.navigator.calls.length, 1);
  assert.equal(env.navigator.calls[0].kind, "get");
  const pk = env.navigator.calls[0].opts.publicKey;
  assert.equal(pk.rpId, "node.example.test");
  assert.equal(pk.allowCredentials.length, 1);
  assert.equal(Buffer.from(pk.allowCredentials[0].id).toString("base64url"), credId);
  assert.equal(pk.userVerification, "required");
  assert.equal(pk.timeout, 300000);
  const signCall = env.fetch.calls.find((c) => c.path === "/init/sign");
  assert.ok(signCall, "POST /init/sign was called");
  const body = JSON.parse(signCall.opts.body);
  assert.equal(body.cred_id, credId);
  assert.ok(body.client_data_json);
  assert.ok(body.authenticator_data);
  assert.ok(body.signature);
  assert.equal(status(env), "Setup is complete. Go back to the terminal.");
});

test("TestG2InitPage_SignStepWithMismatchedChallengeNeverCallsGet", async () => {
  const hashHex = "b".repeat(64);
  const wrongChal = Buffer.from("wrong-challenge").toString("base64url");
  const env = setup({
    routes: {
      "/init/step": {
        body: {
          step: "sign",
          what: "household genesis",
          hash: hashHex,
          challenge: wrongChal,
          cred_id: Buffer.from("cred-id-1").toString("base64url")
        }
      }
    }
  });
  await u.boot(env.deps);
  await settle(); await settle();
  assert.equal(status(env), "This request does not match what it says it signs");
  assert.equal(goBtn(env).hidden, true);
  assert.equal(env.navigator.calls.length, 0);
});

test("TestG2InitPage_WaitRendersMessageAndClickReAsks", async () => {
  const env = setup({
    routes: {
      "/init/step": {
        body: (n) => {
          if (n === 1) { return { step: "wait", message: "Working on it..." }; }
          return { step: "done" };
        }
      }
    }
  });
  await u.boot(env.deps);
  await settle();
  assert.equal(what(env), "Working on it...");
  assert.equal(goBtn(env).hidden, false);
  fire(goBtn(env), "click");
  await settle(); await settle();
  assert.equal(status(env), "Setup is complete. Go back to the terminal.");
  assert.equal(goBtn(env).hidden, true);
});

test("TestG2InitPage_DoneHidesButton", async () => {
  const env = setup({
    routes: {
      "/init/step": { body: { step: "done" } }
    }
  });
  await u.boot(env.deps);
  await settle();
  assert.equal(status(env), "Setup is complete. Go back to the terminal.");
  assert.equal(goBtn(env).hidden, true);
});

test("TestG2InitPage_NotAllowedErrorLeavesButtonVisible", async () => {
  const env = setup({
    routes: {
      "/init/step": {
        body: {
          step: "register",
          rp_id: "node.example.test",
          rp_name: "SkeinWorks",
          user_id: Buffer.from("user-1").toString("base64url"),
          user_name: "owner",
          challenge: Buffer.from("challenge-bytes").toString("base64url")
        }
      }
    }
  });
  env.navigator.credentials.create = () => Promise.reject(new DOMException("Permission denied", "NotAllowedError"));
  await u.boot(env.deps);
  await settle();
  fire(goBtn(env), "click");
  await settle(); await settle();
  assert.match(status(env), /Permission denied|NotAllowedError|Error/);
  assert.equal(goBtn(env).hidden, false);
});

test("TestG2InitPage_BootDoesNothingOnAnotherPath", async () => {
  const env = setup({
    pathname: "/other",
    routes: {
      "/init/step": { body: { step: "done" } }
    }
  });
  await u.boot(env.deps);
  await settle();
  assert.equal(env.fetch.calls.length, 0);
});

test("TestG2InitPage_SourceHasNoForbiddenConstructs", () => {
  const src = readFileSync(new URL("./init.js", import.meta.url), "utf8").replace(/^\s*\/\/.*$/gm, "");
  for (const re of [/setTimeout/, /setInterval/, /innerHTML/, /\beval\(/, /localStorage|sessionStorage/]) {
    assert.equal(re.test(src), false, String(re));
  }
});
