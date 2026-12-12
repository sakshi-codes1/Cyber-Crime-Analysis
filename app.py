import streamlit as st
import psycopg2
from psycopg2.extras import RealDictCursor
import pandas as pd
import matplotlib.pyplot as plt
import hashlib
import hmac
import os

st.set_page_config(page_title="Cyber Crime Analysis", page_icon="🔐", layout="wide")


def get_database_url():
    """Read the Supabase PostgreSQL connection string from Streamlit Secrets or env."""
    try:
        value = st.secrets.get("DATABASE_URL", "")
    except Exception:
        value = ""
    return value or os.getenv("DATABASE_URL", "")


def get_connection():
    database_url = get_database_url()
    if not database_url:
        raise RuntimeError(
            "DATABASE_URL is missing. Add the Supabase PostgreSQL connection string "
            "to Streamlit Secrets."
        )
    return psycopg2.connect(database_url, connect_timeout=15)


def hash_password(password, salt=None):
    salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)
    return salt.hex() + "$" + digest.hex()


def verify_password(password, stored):
    try:
        salt_hex, digest_hex = stored.split("$", 1)
        calculated = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), bytes.fromhex(salt_hex), 200_000
        ).hex()
        return hmac.compare_digest(calculated, digest_hex)
    except Exception:
        return False


def run_query(query, params=(), fetch=False):
    conn = get_connection()
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(query, params)
            if fetch:
                return [dict(row) for row in cur.fetchall()]
            conn.commit()
            return None
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def register_user(username, password):
    existing = run_query(
        "SELECT id FROM public.users WHERE username=%s", (username,), True
    )
    if existing:
        return False, "This username is already registered."
    run_query(
        "INSERT INTO public.users (username, password_hash, role) "
        "VALUES (%s, %s, 'user')",
        (username, hash_password(password)),
    )
    return True, "Account created. You can now log in."


def login_user(username, password):
    rows = run_query(
        "SELECT id, username, password_hash, role "
        "FROM public.users WHERE username=%s",
        (username,),
        True,
    )
    if rows and verify_password(password, rows[0]["password_hash"]):
        user = dict(rows[0])
        user.pop("password_hash", None)
        return user
    return None


def show_dashboard():
    st.title("🔐 Cyber Crime Analysis Dashboard")
    st.caption("Shared dashboard for multiple registered users")
    rows = run_query(
        "SELECT year, category, cases, source FROM public.crime_stats "
        "ORDER BY year, cases DESC",
        fetch=True,
    )
    if not rows:
        st.info("No statistics have been added yet.")
        return

    df = pd.DataFrame(rows)
    years = sorted(df["year"].unique().tolist())
    selected_year = st.selectbox("Select year", years, index=len(years) - 1)
    view = df[df["year"] == selected_year].copy()
    total = int(view["cases"].sum())

    c1, c2 = st.columns(2)
    c1.metric("Year selected", selected_year)
    c2.metric("Cases in displayed categories", f"{total:,}")

    st.subheader("Category-wise data")
    st.dataframe(view[["category", "cases", "source"]], use_container_width=True)

    st.subheader("Bar graph")
    fig, ax = plt.subplots(figsize=(10, 4.8))
    ax.bar(view["category"], view["cases"])
    ax.set_ylabel("Number of registered cases")
    ax.set_xlabel("Category / motive")
    ax.tick_params(axis="x", rotation=35)
    fig.tight_layout()
    st.pyplot(fig)
    plt.close(fig)
    st.subheader("Pie chart")
    fig2, ax2 = plt.subplots(figsize=(10, 7))

    wedges, texts, autotexts = ax2.pie(
    view["cases"],
    labels=None,
    autopct="%1.1f%%",
    startangle=90,
    pctdistance=0.75,
    textprops={"fontsize": 9}
    )

    legend_labels = [
    f"{category} ({cases:,})"
    for category, cases in zip(view["category"], view["cases"])
    ]

    ax2.legend(
    wedges,
    legend_labels,
    title="Category (Cases)",
    loc="center left",
    bbox_to_anchor=(1, 0.5),
    fontsize=8
    )

    ax2.set_title(f"Category distribution ({selected_year})")
    ax2.axis("equal")
    fig2.tight_layout()

    st.pyplot(fig2, use_container_width=True)
    plt.close(fig2)
    
    st.caption(
        "The chart uses the categories currently stored in this database. "
        "It is not a complete classification of every cybercrime type."
    )


def main():
    st.sidebar.title("Navigation")

    if "user" not in st.session_state:
        page = st.sidebar.radio("Choose", ["Login", "Register"])

        if page == "Register":
            st.title("Create a user account")
            username = st.text_input("Username")
            password = st.text_input("Password", type="password")
            confirm = st.text_input("Confirm password", type="password")

            if st.button("Register"):
                if len(username.strip()) < 3:
                    st.error("Username must contain at least 3 characters.")
                elif len(password) < 8:
                    st.error("Use a password with at least 8 characters.")
                elif password != confirm:
                    st.error("Passwords do not match.")
                else:
                    try:
                        ok, msg = register_user(username.strip(), password)
                        (st.success if ok else st.warning)(msg)
                    except psycopg2.Error as e:
                        st.error("Could not create account. The username may already exist.")
                        st.code(str(e))
        else:
            st.title("User Login")
            username = st.text_input("Username")
            password = st.text_input("Password", type="password")

            if st.button("Login"):
                try:
                    user = login_user(username.strip(), password)
                    if user:
                        st.session_state.user = user
                        st.rerun()
                    else:
                        st.error("Incorrect username or password.")
                except (psycopg2.Error, RuntimeError) as e:
                    st.error("Could not connect to the Supabase database. Check DATABASE_URL.")
                    st.code(str(e))
        return

    user = st.session_state.user
    st.sidebar.success(f"Logged in: {user['username']} ({user['role']})")
    page_options = ["Dashboard", "About"]
    if user["role"] == "admin":
        page_options.append("Manage data")

    page = st.sidebar.radio("Open page", page_options)
    if st.sidebar.button("Logout"):
        del st.session_state.user
        st.rerun()

    if page == "Dashboard":
        try:
            show_dashboard()
        except (psycopg2.Error, RuntimeError) as e:
            st.error("Could not load dashboard data. Check the database connection.")
            st.code(str(e))

    elif page == "About":
        st.title("About this project")
        st.write(
            "A Class XII Informatics Practices project demonstrating a multi-user "
            "dashboard using Streamlit, Supabase PostgreSQL, Pandas and Matplotlib."
        )
        st.info(
            "Do not enter names, phone numbers, bank details, passwords or other "
            "personal information into this school demonstration database."
        )

    elif page == "Manage data":
        st.title("Admin: Manage aggregate statistics")
        st.write("Only admin accounts can add or delete aggregate statistics.")

        with st.form("add_data"):
            year = st.number_input("Year", min_value=2000, max_value=2100, value=2024, step=1)
            category = st.text_input("Category / motive")
            cases = st.number_input("Number of cases", min_value=0, value=0, step=1)
            source = st.text_input("Source / reference")
            submitted = st.form_submit_button("Add statistic")

        if submitted:
            if not category.strip() or not source.strip():
                st.error("Enter a category and source.")
            else:
                try:
                    run_query(
                        "INSERT INTO public.crime_stats "
                        "(year, category, cases, source, created_by) "
                        "VALUES (%s, %s, %s, %s, %s)",
                        (int(year), category.strip(), int(cases), source.strip(), user["id"]),
                    )
                    st.success("Statistic added.")
                    st.rerun()
                except psycopg2.Error as e:
                    st.error("Could not add statistic. Check whether this year/category already exists.")
                    st.code(str(e))

        st.subheader("Existing records")
        try:
            records = run_query(
                "SELECT id, year, category, cases, source "
                "FROM public.crime_stats ORDER BY year DESC",
                fetch=True,
            )
            if records:
                st.dataframe(pd.DataFrame(records), use_container_width=True)
                record_id = st.number_input("Record ID to delete", min_value=1, step=1)
                if st.button("Delete selected record"):
                    run_query(
                        "DELETE FROM public.crime_stats WHERE id=%s", (int(record_id),)
                    )
                    st.success("Record deleted.")
                    st.rerun()
        except (psycopg2.Error, RuntimeError) as e:
            st.error("Could not read records from the database.")
            st.code(str(e))


if __name__ == "__main__":
    try:
        main()
    except (psycopg2.Error, RuntimeError) as e:
        st.error("Database connection problem. Check your Supabase DATABASE_URL secret.")
        st.code(str(e))
