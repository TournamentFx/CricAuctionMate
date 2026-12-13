# CricAuctionMate

Flask web app with PostgreSQL storage and a single-page front end (`static/index.html`).

## Run on your computer (optional)

You need a PostgreSQL database. Easiest is a free Neon database (see step 2 below) or a local install.

    python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
    pip install -r requirements.txt
    export DATABASE_URL="postgresql://USER:PASSWORD@HOST/DBNAME?sslmode=require"
    export SECRET_KEY="any-long-random-text"
    export SHARE_KEY="viewkey123"
    python app.py          # open http://localhost:8000

## Put it live (free): Render + Neon + your GoDaddy domain

### Step 1: Put the code on GitHub
1. Create a free account at https://github.com and click **New repository**. Choose **Private**, name it `auction-portal`.
2. Click **uploading an existing file**, drag in everything inside the `auction-portal` folder
   (`app.py`, `requirements.txt`, `static/`, `fonts/`, `README.md`, etc.), then click **Commit changes**.

### Step 2: Create the free database (Neon)
1. Sign up at https://neon.tech (no credit card needed).
2. Click **New project**. Pick the region closest to you (Singapore for India).
3. On the dashboard, click **Connect** and copy the connection string. It looks like
   `postgresql://user:password@ep-xxxx.region.aws.neon.tech/neondb?sslmode=require`. Keep it private.

### Step 3: Create the web service (Render)
1. Sign up at https://render.com with your GitHub account (no credit card needed).
2. Click **New +** → **Web Service** → connect your `auction-portal` repository.
3. Fill in:
   - **Name:** `auction-portal`
   - **Region:** closest to you (Singapore if offered on the free plan, otherwise Oregon)
   - **Runtime:** Python 3
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `gunicorn -b 0.0.0.0:$PORT --workers 2 app:app`
   - **Instance Type:** Free
4. Open **Environment Variables** and add:
   | Key | Value |
   |---|---|
   | `DATABASE_URL` | the Neon connection string from step 2 |
   | `SECRET_KEY` | a long random text (for example, 40+ random letters and numbers) |
   | `SHARE_KEY` | a secret key for read-only viewers, e.g. `watch-2026-xyz` |
   | `COOKIE_SECURE` | `1` |
   | `PYTHON_VERSION` | `3.12.0` |
5. Click **Create Web Service** and wait for the first deploy (3–5 minutes). The logs should end with
   `Listening at` and show no errors. Your site is now at `https://auction-portal-XXXX.onrender.com`.

### Step 4: Connect your GoDaddy domain
1. In Render, open your service → **Settings** → **Custom Domains** → **Add Custom Domain**.
   Enter `auction.yourdomain.com` (use your own domain). Render shows a target such as
   `auction-portal-xxxx.onrender.com`. Copy it.
2. In GoDaddy, go to **My Products** → your domain → **DNS** → **Manage DNS**.
3. If there is an existing record named `auction`, delete it.
4. Click **Add New Record**:
   - **Type:** CNAME
   - **Name:** `auction`
   - **Value:** the Render target from step 1
   - **TTL:** default
5. Save. DNS can take 10 minutes to a few hours. Render then issues a free HTTPS certificate automatically.
   Check the **Custom Domains** page until it shows as verified.

### Step 5: Test it
1. Open `https://auction.yourdomain.com`. The sign-in screen should appear.
2. Click **Create account**, then create a league and add teams.
3. Turn on **Rules & sharing → Accept player self-registration** and open the registration link.
4. For a read-only viewer link, use `https://auction.yourdomain.com/?k=YOUR_SHARE_KEY`.

## Good to know (free plan)
- **Sleep:** Render's free service sleeps after 15 minutes without visitors. The first visit after that
  takes about 30–60 seconds. While a page is open, its automatic updates keep the service awake.
- **Data:** everything is stored in Neon, so restarts and redeploys don't lose data.
- **Limits:** Neon's free plan allows 1 GB of data. Each photo uses roughly 30–60 KB, so this is plenty for
  several thousand players.
- **Backups:** export your squads (CSV/PDF) regularly. Neon also keeps some restore history on its free plan.
- **Secrets:** never share `SECRET_KEY`, the database connection string, or your GitHub token.

## Troubleshooting
- **Deploy fails with `DATABASE_URL is not set`:** add the variable on Render's Environment page, then redeploy.
- **"Sign in to view" or cookies not saving:** make sure `COOKIE_SECURE` is `1` and you open the `https://` address.
- **Domain not working:** check the CNAME name is exactly `auction` and the value matches Render's target.
  DNS changes can take a few hours.
- **Logs:** Render → your service → **Logs** shows every error with a traceback.
