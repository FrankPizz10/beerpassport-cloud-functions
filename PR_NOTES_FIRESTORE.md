# Secure Firestore user data: audit, least-privilege rules, emulator tests

Branch: `security/firestore-user-rules` (from master 936ebd3). Nothing in
this change is deployed; no command was run against the real Firebase
project. All emulator work used the demo project id `demo-beerpassport`.

## The problem

The deployed `firestore.rules` granted unconditional access with no auth
check at all (original file, lines 4 to 9):

```
match /users/{userId} {
  allow read, write;
}
match /users/{userId}/tried/{documentId} {
  allow create, read, write;
}
```

Anyone on the internet, signed in or not, could read, create, overwrite,
or delete any user's document and any document in the `tried`
subcollection, as long as they knew or guessed the ids.

## Audit findings

Every grant in the new rules traces to a cited line below. "Verified"
means found in source in GitHub at the stated revision.

### Cloud Functions (this repo, master 936ebd3)

- `functions/index.js` is the only function source (37 lines). It calls
  `admin.initializeApp()` (line 14) but performs **no Firestore reads or
  writes anywhere**: the only exports are `helloWorld` (line 21, an
  onRequest hello world) and `addAdminRole` (line 30, a callable that
  unconditionally throws `permission-denied`). A repo-wide search for
  `firestore` finds only the firebase.json wiring and a commented import
  example in the file header.
- Even if functions did use Firestore, the Admin SDK bypasses security
  rules entirely, so functions usage could never justify client access.

### Mobile app (FrankPizz10/beer-passport, main at 08878d6)

- Firestore is **not used at all** in the current app.
  `Models/firebase.tsx` line 10 comments out the `getFirestore` import
  and line 61 comments out `export const db = getFirestore(app)`. The
  app initializes Firebase Auth (lines 41 to 52) and Analytics only.
  A search of the whole source tree for `getFirestore`, `onSnapshot`,
  `getDoc`, `setDoc`, `updateDoc`, `addDoc`, `deleteDoc`, `collection(`,
  and `doc(` matches nothing outside those two commented lines.
- User and tried-beer data comes from the Postgres-backed REST API with
  a Firebase Auth ID token in the `Authorization` header:
  `Controllers/YourBeersController.tsx` line 13 gets the token, lines 38
  to 39 call `/api/triedbeers/{userId}` and `/api/likedbeers/{userId}`;
  `Models/Requests.ts` lines 217, 230, 268, and 319 call `/api/users`
  endpoints. The API identifies users by their numeric SQL id, not by
  Firestore document id.
- Cross-user reads exist but go through the API, not Firestore:
  `screens/OtherUserScreen.tsx` line 90 loads a friend's tried and liked
  beers via the same REST controller. Owner-only or denied Firestore
  rules therefore break no friend feature.
- Git history: the only Firestore client usage that ever existed was a
  read of the whole `users` collection (`getAllUsers` in
  `Models/Collections.ts`, added 2023-04-24 in commit b8558ae "Users
  Collection"). That file was deleted in commit 6199634 when the app
  moved to the REST API. Across the entire history there has never been
  a `setDoc`, `addDoc`, or `onSnapshot` call, and the Firestore `tried`
  subcollection was never referenced; every historical "tried" hit is a
  REST URL.

### API server (FrankPizz10/beer-passport-server, release/2.0 at c5d49a3)

- No Firestore usage. A repo-wide search for `firestore` finds no code
  hits (the only hit is `IMPLEMENTATION_NOTES.md` line 154, which
  references this rules fix). The Firebase Admin SDK is initialized in
  `src/Firebase/firebase.ts` but used for Auth only:
  `verifyIdToken` in `src/Middleware/authUsers.ts` lines 44 and 99, and
  `admin.auth().listUsers()` in `src/Routes/admins.ts` line 31. All data
  lives in Postgres via Prisma. Verified, not assumed.

### Admin web app (FrankPizz10/beer-passport-admin, master at 633753b)

- `src/Firebase/firebase.tsx` line 4 imports `getFirestore` and line 46
  exports `db = getFirestore(app)`, but **nothing ever calls it**: the
  only imports of that module anywhere in `src/` are of `auth`
  (`src/MainScreen/SignInPage.tsx` line 5, `src/api/client.ts` line 1,
  `src/layout/AdminLayout.tsx` line 4, plus test mocks). A search for
  every Firestore API entry point across `src/` and `server/src/`
  returns zero calls. An initialized but unused handle makes no
  requests and needs no rules grants.

### Conclusion per path

| Path | Verified client reads | Verified client writes | Verdict |
| --- | --- | --- | --- |
| `/users/{userId}` | None in any current client. Historical read-only use (whole collection) deleted in Oct 2023. | None, ever, in any repo or in mobile git history. | Deny all client access. |
| `/users/{userId}/tried/{documentId}` | None in any repo or in mobile git history. | None, ever. | Deny all client access. |

Are the documents still needed? As a data store, no. Postgres is the
system of record for users and beer logs; the Firestore user documents
were a 2023 prototype-era mirror that the app stopped reading in
October 2023. If documents still exist in production Firestore they are
stale legacy data. This change does not delete them (production data is
out of scope); whether to clean them up is a separate decision for
Frank after a look at the Firebase console.

## The new rules

`firestore.rules` now reads, in full:

```
rules_version = '2';

service cloud.firestore {
  match /databases/{database}/documents {
    // (audit comments omitted here; see the file)
    match /users/{userId} {
      allow read, write: if false;
    }
    match /users/{userId}/tried/{documentId} {
      allow read, write: if false;
    }
  }
}
```

Justification and notes:

- There are **no positive grants at all**, because the verified client
  operation set for both paths is empty. Denying everyone, including
  the document owner, is the least-privilege rule compatible with
  verified usage, and it is the "if unused, deny client access" outcome
  the task called for.
- The denials are spelled out as `allow read, write: if false;` rather
  than by deleting the match blocks, because the rules compiler
  **rejects a match body with no declarations**. Verified in the
  emulator: an earlier draft with comment-only match blocks failed to
  compile with `L32:3 The 'match' body must contain at least one
  declaration.` Explicit `if false` has exactly the same effect as
  Firestore's default deny, which continues to cover every other path.
- `rules_version = '2';` was added (the old file had none). No other
  rules existed before, and none were changed; `firebase.json` wiring
  (rules and indexes file references) is untouched, as is
  `.firebaserc`.
- Backends are unaffected: the Admin SDK (Cloud Functions, API server)
  bypasses rules entirely.
- If a future client genuinely needs its own user documents, the rules
  file itself documents the intended owner-only pattern
  (`request.auth != null && request.auth.uid == userId`) and requires
  updating the emulator tests in the same change.

## Emulator tests

Suite: `test/firestore.rules.test.js`, using
`@firebase/rules-unit-testing` v6 against the Firestore emulator,
project id `demo-beerpassport` only. Run it with:

```
npm install
npm run test:rules
```

(`test:rules` runs `firebase emulators:exec --only firestore --project
demo-beerpassport "node --test test/firestore.rules.test.js"`. Requires
a JDK 21 or newer on PATH; firebase-tools v15 refuses older Java.)

The suite seeds a real user document and tried document with rules
bypassed (standing in for an Admin SDK backend), so every denial below
is a permission denial against existing data, not a missing-document
artifact. 9 tests:

1. Control: rules-bypassed access reads the seeded documents (passes
   under both old and new rules; proves the seed worked).
2. `/users/{userId}`: anonymous read, create, update, delete all denied.
3. `/users/{userId}`: the owner is denied every operation on their own
   document (the verified operation set is empty).
4. `/users/{userId}`: another signed-in user is denied every operation
   on the owner's document.
5. `/users/{userId}`: listing the `users` collection is denied to
   anonymous, owner, and other user (this closes the 2023-era
   read-everyone pattern for good).
6. `/users/{userId}/tried/{documentId}`: anonymous read, list, create,
   update, delete all denied.
7. `/users/{userId}/tried/{documentId}`: owner denied every operation
   on their own tried documents.
8. `/users/{userId}/tried/{documentId}`: another signed-in user denied
   every operation on the owner's tried documents.
9. Default deny: unrelated collections (for example `/beers/{id}`) are
   denied to anonymous and signed-in users.

### Results (this VM, 2026-12-01)

- Against the **new rules**: 9 of 9 tests pass.
- Control run against the **original rules** (same suite, rules file
  temporarily restored from git): 7 of 9 fail, 2 pass (the seed control
  and the unrelated-collections test, both expected to pass under the
  old rules). The suite therefore actually detects the vulnerability;
  it is not a rubber stamp.
- The rules also compile cleanly in the emulator (the suite cannot
  start otherwise), which is how the empty-match-body compiler error
  described above was caught.

Environment notes for this VM only: the sandbox ships without Java, so
OpenJDK 21 was installed via apt. The sandbox also resolves `localhost`
IPv6-first while the emulator JVM binds IPv4, which made rules uploads
fail with a 503 "Network closed for unknown reason" until the suite was
run with `JAVA_TOOL_OPTIONS=-Djava.net.preferIPv4Stack=true`. That flag
is a local workaround for this VM's networking, not part of the test
script; CI runners with a standard JDK 21 setup run `npm run test:rules`
as-is.

## Rollout impact

- **Independent of the functions deploy.** The GitHub workflow in this
  repo deploys functions only; `DEPLOYMENT.md` line 15 states it does
  not deploy Firestore rules or indexes. Rules ship on their own with
  `firebase deploy --only firestore:rules`, so the currently failing,
  separately tracked functions master deploy neither blocks nor is
  affected by this change. (No deploy of any kind was run for this PR.)
- **What could break:** any client that relies on today's open access.
  Verified clients: none, per the audit above. The exposure is
  unverified clients:
  - Installed mobile builds from the April to October 2023 window,
    which read the `users` collection directly. Those builds are over
    two years old (current app version is 1.0.12) and their other API
    assumptions are equally dated, but if one is still in use, its user
    search would start failing with permission errors. Nothing else in
    any 2023 build wrote to Firestore, so no data loss path exists.
  - Unknown third parties. The rules were world-open, so it is
    impossible to prove nobody else built something against these
    paths. That is an argument for closing them promptly, and for
    watching denied-request metrics after deploy.
- **Safe rollout sequence** (for Frank or his operator, not done here):
  1. Merge this PR.
  2. Save the currently deployed rules file (the pre-change version in
     git history) as the rollback artifact.
  3. Deploy rules only: `firebase deploy --only firestore:rules
     --project beerpassport-b31d8`, in a quiet window.
  4. For one to two weeks, watch the Firebase console's Firestore usage
     and rules evaluation metrics for a spike in denied requests, plus
     mobile app error reports.
  5. Rollback, if ever needed, is redeploying the saved rules file;
     rules take effect within minutes and no data migration is
     involved in either direction.
- **Residual risk, stated plainly:** the audit covered source in
  GitHub (mobile main plus its full git history, admin master, server
  release/2.0, functions master). It did not and cannot cover every
  installed app binary, private forks, or the actual contents of
  production Firestore, none of which were inspected. If production
  Firestore still holds `/users` documents, they remain stored after
  this change; rules control access, not retention.

## Files changed

- `firestore.rules`: unconditional grants replaced with explicit
  denials and the audit rationale in comments; `rules_version = '2'`
  added.
- `test/firestore.rules.test.js`: new emulator test suite (9 tests).
- `package.json`: `test:rules` script; devDependencies `firebase`,
  `@firebase/rules-unit-testing`, `firebase-tools` (test tooling only).
- `package-lock.json`: lockfile for the new devDependencies.
