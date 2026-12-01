"""Verify the latest persisted log record through Oracle Thin mode.

Run inside the processing-service image, or in an environment with
processing-service/requirements.txt installed and Oracle variables set.
"""
import os

import oracledb


def main():
    connection = oracledb.connect(
        user=os.getenv("ORACLE_USER", "sentinel_app"),
        password=os.environ["ORACLE_APP_PASSWORD"],
        dsn=os.getenv("ORACLE_CONNECT_STRING", "localhost:1521/FREEPDB1"),
    )
    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT RAWTOHEX(log_id), message, service, level, trace_id, host,
                       timestamp_log, is_anomaly, ai_explanation, cluster_id,
                       timestamp_processed
                FROM logs
                ORDER BY timestamp_log DESC NULLS LAST, log_id DESC
                FETCH FIRST 1 ROW ONLY
                """
            )
            row = cursor.fetchone()
            if not row:
                print("No logs found in Oracle.")
                return 1
            print("Latest Oracle log:")
            for name, value in zip((column[0].lower() for column in cursor.description), row):
                print(f"{name}: {value}")
            return 0
    finally:
        connection.close()


if __name__ == "__main__":
    raise SystemExit(main())
