import os
import mysql.connector
from mysql.connector import Error

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass


def check_mysql_connection():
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
            cursor.execute("SHOW TABLES")
            print("Tables:", cursor.fetchall())
            cursor.close()
            connection.close()

    except Error as error:
        print("MySQL connection failed:", error)


if __name__ == "__main__":
    check_mysql_connection()
