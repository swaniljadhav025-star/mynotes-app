# Notes app - setup (about 20 minutes)

## A. Free server for IDs and notes (Supabase)
1. supabase.com -> sign up -> **New project** (any name, choose a password, pick the nearest region).
2. When it is ready: **SQL Editor -> New query**, paste all of `server/setup.sql`, tap **Run**. It should say "Success".
3. **Project Settings -> API** (or "API Keys"): copy the **Project URL** and the **anon / publishable key**.

## B. GitHub
4. Create a **Public** repo `notes-app` and upload everything from this folder (including the hidden `.github` folder).
5. Repo **Settings -> Secrets and variables -> Actions -> Variables tab -> New repository variable**. Add two:
   - `SUPABASE_URL` = the Project URL
   - `SUPABASE_ANON_KEY` = the anon / publishable key
6. Repo **Settings -> Pages -> Source = GitHub Actions**.
7. **Actions** tab -> "Build app and website" -> **Run workflow**. Wait for the green tick.

## C. Share
8. Website with the Download button: `https://YOURNAME.github.io/notes-app/`
9. Anyone installs the APK, taps **Create an ID**, picks an ID nobody has used, sets a password. Done.

Notes
- IDs are unique. Two people can never get the same ID.
- No email, so there is no password reset. If someone forgets, they have to make a new ID.
- If you change anything in `www/` and upload it, the workflow builds a new APK automatically. Installing it over the old one keeps users' data.
