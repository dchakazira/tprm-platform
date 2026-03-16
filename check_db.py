import sqlite3

conn = sqlite3.connect('instance/vendors.db')
cursor = conn.cursor()

# List all columns in the vendor table
cursor.execute("PRAGMA table_info(vendor)")
columns = cursor.fetchall()
print("Columns in 'vendor' table:")
for col in columns:
    print(col)

conn.close()