CYBER CRIME ANALYSIS - SUPABASE VERSION

Files in this ZIP:
- app.py: Streamlit application updated for PostgreSQL
- schema.sql: PostgreSQL tables for Supabase
- create_admin.py: one-time admin account creator
- requirements.txt: Python packages

IMPORTANT:
1. The old project files use MySQL. These replacement files use PostgreSQL.
2. Do not upload database passwords or the DATABASE_URL to GitHub.
3. Do not share passwords, connection strings, or secret keys in chat or screenshots.
4. Run schema.sql in Supabase SQL Editor only after checking the project and confirming the setup.
5. The Streamlit app uses a server-side DATABASE_URL secret. Do not put it in public code.

The SQL schema creates custom app login accounts in public.users. This is separate from
Supabase Auth. The Streamlit server connects to the database using DATABASE_URL.
