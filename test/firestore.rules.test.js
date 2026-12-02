/**
 * Firestore security rules tests for BeerPassport.
 *
 * Runs against the Firestore emulator with the demo project id
 * "demo-beerpassport" only. Never point this at a real project.
 *
 * Expected behavior of the current firestore.rules: NO client access.
 * The audit behind the rules (see PR_NOTES_FIRESTORE.md) found no
 * verified Firestore client usage of /users/{userId} or
 * /users/{userId}/tried/{documentId} in the mobile app, the admin web
 * app, the API server, or Cloud Functions, so the rules deny both
 * paths explicitly (`if false`, required because the compiler rejects
 * an empty match body) and every other path by Firestore's default
 * deny. Backends using the Firebase Admin SDK bypass rules entirely
 * and are unaffected; withSecurityRulesDisabled below stands in for
 * them.
 *
 * Every test therefore asserts DENIAL, including for the document
 * owner: "exactly the verified operations succeed" and the verified
 * operation set is empty. If a future change grants any client access,
 * these tests must be updated deliberately, operation by operation.
 *
 * Run with: npm run test:rules
 */

const { describe, it, before, after } = require("node:test");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const {
  initializeTestEnvironment,
  assertFails,
  assertSucceeds,
} = require("@firebase/rules-unit-testing");

const PROJECT_ID = "demo-beerpassport";
const OWNER = "alice";
const OTHER = "bob";

let testEnv;
let anonDb;
let ownerDb;
let otherDb;

function emulatorAddress() {
  const fromEnv = process.env.FIRESTORE_EMULATOR_HOST;
  if (fromEnv) {
    const [host, port] = fromEnv.split(":");
    return { host, port: Number(port) };
  }
  return { host: "127.0.0.1", port: 8080 };
}

before(async () => {
  const { host, port } = emulatorAddress();
  testEnv = await initializeTestEnvironment({
    projectId: PROJECT_ID,
    firestore: {
      rules: readFileSync(join(__dirname, "..", "firestore.rules"), "utf8"),
      host,
      port,
    },
  });

  anonDb = testEnv.unauthenticatedContext().firestore();
  ownerDb = testEnv.authenticatedContext(OWNER).firestore();
  otherDb = testEnv.authenticatedContext(OTHER).firestore();

  // Seed real documents with rules bypassed (what an Admin SDK backend
  // could do), so the denials below are permission denials against
  // existing data, not artifacts of missing documents.
  await testEnv.withSecurityRulesDisabled(async (context) => {
    const db = context.firestore();
    await db.doc(`users/${OWNER}`).set({
      user_name: "alice",
      email: "alice@example.com",
    });
    await db.doc(`users/${OWNER}/tried/beer-1`).set({
      beer_id: 1,
      tried: true,
    });
  });
});

after(async () => {
  if (testEnv) {
    await testEnv.cleanup();
  }
});

describe("control: seeded data exists when rules are bypassed", () => {
  it("Admin-SDK-style access reads the seeded documents", async () => {
    await testEnv.withSecurityRulesDisabled(async (context) => {
      const db = context.firestore();
      await assertSucceeds(db.doc(`users/${OWNER}`).get());
      await assertSucceeds(db.doc(`users/${OWNER}/tried/beer-1`).get());
    });
  });
});

describe("/users/{userId}", () => {
  it("denies anonymous read, create, update, and delete", async () => {
    await assertFails(anonDb.doc(`users/${OWNER}`).get());
    await assertFails(anonDb.doc("users/carol").set({ user_name: "carol" }));
    await assertFails(anonDb.doc(`users/${OWNER}`).update({ user_name: "x" }));
    await assertFails(anonDb.doc(`users/${OWNER}`).delete());
  });

  it("denies the owner every operation on their own document", async () => {
    await assertFails(ownerDb.doc(`users/${OWNER}`).get());
    await assertFails(
      ownerDb.doc(`users/${OWNER}`).set({ user_name: "alice2" }),
    );
    await assertFails(
      ownerDb.doc(`users/${OWNER}`).update({ user_name: "alice2" }),
    );
    await assertFails(ownerDb.doc(`users/${OWNER}`).delete());
  });

  it("denies another signed-in user every operation on the owner's document", async () => {
    await assertFails(otherDb.doc(`users/${OWNER}`).get());
    await assertFails(
      otherDb.doc(`users/${OWNER}`).set({ user_name: "mallory" }),
    );
    await assertFails(
      otherDb.doc(`users/${OWNER}`).update({ user_name: "mallory" }),
    );
    await assertFails(otherDb.doc(`users/${OWNER}`).delete());
  });

  it("denies listing the users collection to everyone", async () => {
    await assertFails(anonDb.collection("users").get());
    await assertFails(ownerDb.collection("users").get());
    await assertFails(otherDb.collection("users").get());
  });
});

describe("/users/{userId}/tried/{documentId}", () => {
  it("denies anonymous read, list, create, update, and delete", async () => {
    await assertFails(anonDb.doc(`users/${OWNER}/tried/beer-1`).get());
    await assertFails(anonDb.collection(`users/${OWNER}/tried`).get());
    await assertFails(
      anonDb.collection(`users/${OWNER}/tried`).add({ beer_id: 2 }),
    );
    await assertFails(
      anonDb.doc(`users/${OWNER}/tried/beer-1`).update({ tried: false }),
    );
    await assertFails(anonDb.doc(`users/${OWNER}/tried/beer-1`).delete());
  });

  it("denies the owner every operation on their own tried documents", async () => {
    await assertFails(ownerDb.doc(`users/${OWNER}/tried/beer-1`).get());
    await assertFails(ownerDb.collection(`users/${OWNER}/tried`).get());
    await assertFails(
      ownerDb.collection(`users/${OWNER}/tried`).add({ beer_id: 2 }),
    );
    await assertFails(
      ownerDb.doc(`users/${OWNER}/tried/beer-2`).set({ beer_id: 2 }),
    );
    await assertFails(
      ownerDb.doc(`users/${OWNER}/tried/beer-1`).update({ tried: false }),
    );
    await assertFails(ownerDb.doc(`users/${OWNER}/tried/beer-1`).delete());
  });

  it("denies another signed-in user every operation on the owner's tried documents", async () => {
    await assertFails(otherDb.doc(`users/${OWNER}/tried/beer-1`).get());
    await assertFails(otherDb.collection(`users/${OWNER}/tried`).get());
    await assertFails(
      otherDb.collection(`users/${OWNER}/tried`).add({ beer_id: 3 }),
    );
    await assertFails(
      otherDb.doc(`users/${OWNER}/tried/beer-1`).update({ tried: false }),
    );
    await assertFails(otherDb.doc(`users/${OWNER}/tried/beer-1`).delete());
  });
});

describe("default deny outside the audited paths", () => {
  it("denies access to unrelated collections", async () => {
    await assertFails(ownerDb.doc("beers/some-beer").get());
    await assertFails(anonDb.collection("beers").get());
  });
});
