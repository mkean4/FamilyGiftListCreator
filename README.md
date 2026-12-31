FAMILYGIFTLIST CREATOR — LIVE SERVER SETUP

WHAT THIS VERSION DOES
- Replaces the code/ZIP generator with a live family registration form.
- Saves family surname, preferred keyword, child names/emojis and family administration password.
- Adds a small Management button at the top-right.
- Management is protected by a separate master management password.
- Latest 200 registrations are displayed newest first.
- Family administration passwords are encrypted before being stored in Firebase.

IMPORTANT
The package contains the server code, but the live server is not connected until you add your own Firebase Realtime Database credentials and deploy this folder to Netlify. Do not put credentials in index.html or GitHub.

1. CREATE THE CENTRAL FIREBASE DATABASE
- In Firebase Console, create or select ONE central project for the Creator.
- Open Realtime Database and create a database.
- Copy the database URL.
- In Realtime Database Rules, use the contents of database.rules.json (deny all public reads/writes). The Netlify server uses the private service account.

2. CREATE A FIREBASE SERVICE ACCOUNT
- Firebase Console → Project settings → Service accounts → Generate new private key.
- Keep the downloaded JSON private. Do not upload it to GitHub or send it in chat.

3. DEPLOY THIS FOLDER TO NETLIFY
- Create a NEW Netlify site for the Creator (or replace the files in the existing Creator site's repository).
- Upload/commit all files, preserving netlify/functions/creator.js.
- Netlify detects the function automatically.

4. ADD THESE NETLIFY ENVIRONMENT VARIABLES
FIREBASE_DATABASE_URL = the Realtime Database URL
FIREBASE_SERVICE_ACCOUNT = the complete service-account JSON
CREATOR_ADMIN_PASSWORD = a new private password used only for the small Management button
CREATOR_SESSION_SECRET = a long random secret (at least 32 random characters)
CREATOR_ENCRYPTION_KEY = exactly 64 hexadecimal characters

Generate a suitable encryption key with:
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"

Do not use the family password as CREATOR_ADMIN_PASSWORD. The management password is for the Creator owner only.

5. DEPLOY
- Save the environment variables.
- Trigger a fresh production deploy.
- Open the Creator site and submit a test family.
- Open Management in the top-right and sign in with CREATOR_ADMIN_PASSWORD.
- Confirm the test registration appears.
- Delete the test submission from the Firebase Realtime Database if you do not want to retain it.

DATABASE STRUCTURE
creatorSubmissions/items/<submission-id> stores each registration.
creatorSubmissions/keywordIndex/<keyword> prevents duplicate keywords.

SECURITY NOTES
- Public users can submit registrations but cannot read the database.
- Only the Netlify function's Firebase service account can read/write.
- Family administration passwords are encrypted using AES-256-GCM.
- Management login uses a separate server-side password and signed expiring session.
- Anyone with Management access can view the submitted family password. Protect the management password carefully.
- This project is a registration/collection system. It does not automatically create each family's separate gift-list website.
