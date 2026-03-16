# Put Your TPRM Project on GitHub – Step-by-Step

Follow these steps in order. You can copy and paste the commands (the parts in gray boxes) into PowerShell. Replace anything in **square brackets** with your own details.

---

## Before you start

- You need a **GitHub account**. If you don’t have one: go to https://github.com and click **Sign up**.
- Keep your **`.env`** file secret. The project’s `.gitignore` is already set so `.env` is **not** uploaded. Do not remove that.

---

## Step 1: Open PowerShell in your project folder

1. Press **Windows key**, type **PowerShell**, click **Windows PowerShell**.
2. Go to your project folder by typing (change the path if your folder is somewhere else):

```
cd C:\Users\dchak\Desktop\tprm-platform
```

Press **Enter**.

---

## Step 2: Turn this folder into a Git project (first time only)

Copy and paste this, then press **Enter**:

```
git init
```

You should see: `Initialized empty Git repository...`

---

## Step 3: Add all your project files

Copy and paste these two commands, one at a time (press **Enter** after each):

```
git add .
```

```
git status
```

You should see a list of files. You should **not** see `.env` or the `venv` folder in that list (they are ignored). If you do see `.env`, stop and don’t continue until we fix `.gitignore`.

---

## Step 4: Save your first snapshot (commit)

Copy and paste this (you can change the message in quotes if you like):

```
git commit -m "Initial commit: TPRM platform with AI-assisted risk summary"
```

Press **Enter**.

**If Git says “Please tell me who you are” or asks for your name/email:**  
Run these once (use your real name and the email tied to your GitHub account):

```
git config --global user.name "Your Name"
```

```
git config --global user.email "your-email@example.com"
```

Then run the commit command again.

**If PowerShell gives an error about the quotes:**  
Use this version with single quotes around the message:

```
git commit -m 'Initial commit: TPRM platform with AI-assisted risk summary'
```

**If it says “nothing added to commit”:**  
Run `git add .` again, then `git status` to see if files are listed. Then run the commit again.

---

## Step 5: Create a new repository on GitHub

1. Open your browser and go to **https://github.com**.
2. Log in.
3. Click the **+** (plus) at the top right → **New repository**.
4. Fill in:
   - **Repository name:** `tprm-platform` (or any name you like, e.g. `third-party-risk-management`)
   - **Description (optional):** e.g. `Lightweight third-party risk management platform for SMBs (Flask, NIST CSF, VirusTotal, AI-assisted summaries)`
   - Leave **Public** selected.
   - Do **not** check “Add a README” or “Add .gitignore” (you already have these).
5. Click **Create repository**.

---

## Step 6: Connect your PC folder to GitHub

GitHub will show you a page with commands. Use these instead (replace **YOUR_USERNAME** with your real GitHub username and **tprm-platform** if you used a different repo name):

```
git remote add origin https://github.com/YOUR_USERNAME/tprm-platform.git
```

Example: if your username is `johndoe`, you would paste:

```
git remote add origin https://github.com/johndoe/tprm-platform.git
```

Press **Enter**.

---

## Step 7: Push your code to GitHub

Copy and paste:

```
git branch -M main
```

Press **Enter**. Then:

```
git push -u origin main
```

Press **Enter**.

- If it asks for your **username**: type your GitHub username and press **Enter**.
- If it asks for your **password**: use a **Personal Access Token**, not your normal password.  
  - To create one: GitHub → your profile picture (top right) → **Settings** → **Developer settings** → **Personal access tokens** → **Tokens (classic)** → **Generate new token**. Give it a name, tick **repo**, then generate and **copy the token**. Paste that when Git asks for a password.

After it finishes, refresh the repository page on GitHub. You should see all your project files.

---

## Step 8 (optional): Make it look good on your profile

1. On your GitHub repo page, click the **⚙️ (gear)** next to “About” on the right.
2. Add a **short description** (e.g. `TPRM platform for SMBs – Flask, NIST CSF, VirusTotal, AI summaries`).
3. Add **Topics** (click “Add topics” and type, then press Enter): e.g. `flask`, `python`, `cybersecurity`, `risk-management`, `nist`, `third-party-risk`.
4. Click **Save changes**.
5. To **pin** the repo on your profile: go to your profile page (click your username), click **Customize your pins**, then pin **tprm-platform**.

---

## Updating GitHub when you change the project later

Whenever you’ve made changes and want to update GitHub, run these from the same folder in PowerShell (same `cd` as in Step 1):

```
cd C:\Users\dchak\Desktop\tprm-platform
```

```
git add .
```

```
git commit -m "Describe what you changed in a few words"
```

```
git push
```

---

## Quick copy-paste summary (after repo is created on GitHub)

Run these in order in PowerShell (replace **YOUR_USERNAME** and **tprm-platform** if needed):

```
cd C:\Users\dchak\Desktop\tprm-platform
git init
git add .
git commit -m "Initial commit: TPRM platform with AI-assisted risk summary"
git remote add origin https://github.com/YOUR_USERNAME/tprm-platform.git
git branch -M main
git push -u origin main
```

After the first time, to update:

```
cd C:\Users\dchak\Desktop\tprm-platform
git add .
git commit -m "Your short description of changes"
git push
```
