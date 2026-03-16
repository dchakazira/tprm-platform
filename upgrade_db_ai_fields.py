"""One-off helper to add AI-related columns to the existing SQLite database.

This script is safe to run multiple times; it will only add columns that are
missing. It is intended for local development / capstone use rather than as a
general migration framework.
"""

import os
import sqlite3

from app import app, default_sqlite_path


def column_exists(cursor, table: str, column: str) -> bool:
    cursor.execute(f"PRAGMA table_info({table})")
    for row in cursor.fetchall():
        if row[1] == column:
            return True
    return False


def main() -> None:
    db_path = os.getenv("DATABASE_FILE", default_sqlite_path)
    print(f"Using SQLite database at: {db_path}")

    conn = sqlite3.connect(db_path)
    cur = conn.cursor()

    # Vendor AI narrative fields
    if not column_exists(cur, "vendor", "ai_risk_narrative"):
        print("Adding vendor.ai_risk_narrative ...")
        cur.execute("ALTER TABLE vendor ADD COLUMN ai_risk_narrative TEXT")
    else:
        print("vendor.ai_risk_narrative already exists.")

    if not column_exists(cur, "vendor", "ai_narrative_generated_at"):
        print("Adding vendor.ai_narrative_generated_at ...")
        cur.execute("ALTER TABLE vendor ADD COLUMN ai_narrative_generated_at DATETIME")
    else:
        print("vendor.ai_narrative_generated_at already exists.")

    # Questionnaire AI fields
    if not column_exists(cur, "questionnaire", "ai_summary"):
        print("Adding questionnaire.ai_summary ...")
        cur.execute("ALTER TABLE questionnaire ADD COLUMN ai_summary TEXT")
    else:
        print("questionnaire.ai_summary already exists.")

    if not column_exists(cur, "questionnaire", "ai_red_flags"):
        print("Adding questionnaire.ai_red_flags ...")
        cur.execute("ALTER TABLE questionnaire ADD COLUMN ai_red_flags TEXT")
    else:
        print("questionnaire.ai_red_flags already exists.")

    if not column_exists(cur, "questionnaire", "ai_analyzed_at"):
        print("Adding questionnaire.ai_analyzed_at ...")
        cur.execute("ALTER TABLE questionnaire ADD COLUMN ai_analyzed_at DATETIME")
    else:
        print("questionnaire.ai_analyzed_at already exists.")

    conn.commit()
    conn.close()
    print("Schema upgrade complete.")


if __name__ == "__main__":
    # Ensure Flask application context exists so default_sqlite_path is defined.
    with app.app_context():
        main()

