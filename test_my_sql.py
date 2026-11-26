"""
UniversalQR Standalone MySQL Connectivity Diagnostic Tool
Checks database connectivity using environment configuration without exposing credentials.
"""

import os
import mysql.connector
from mysql.connector import Error

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass


def check_mysql_connection() -> bool:
    """Test MySQL connection and print available tables cleanly."""
    connection = None
    try:
        connection = mysql.connector.connect(
            host=os.getenv("MYSQL_HOST", "localhost"),
            user=os.getenv("MYSQL_USER", "root"),
            password=os.getenv("MYSQL_PASSWORD", ""),
            database=os.getenv("MYSQL_DATABASE", "universal_qr"),
            port=int(os.getenv("MYSQL_PORT", "3306")),
            connection_timeout=5,
        )
        if connection.is_connected():
            print("MySQL connected successfully!")
            cursor = connection.cursor()
            try:
                cursor.execute("SHOW TABLES")
                print("Tables:", cursor.fetchall())
            finally:
                cursor.close()
            return True
    except Error as error:
        print(f"MySQL connection failed ({type(error).__name__}): {error.msg}")
    finally:
        if connection is not None and connection.is_connected():
            connection.close()
    return False


if __name__ == "__main__":
    check_mysql_connection()
