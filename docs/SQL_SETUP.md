# SQL Setup (macOS + Windows)

This project uses PostgreSQL. Follow the steps below to install Postgres, create a database/user, and run the migrations.

## macOS (Homebrew)

1. Install PostgreSQL:

```sh
brew install postgresql
```

2. Start the service:

```sh
brew services start postgresql
```

3. Create a user and database (example values):

```sh
createuser -s vulnscanner
createdb -O vulnscanner vulnscanner_db
```

4. Run the migrations (from the repo root):

```sh
psql -U vulnscanner -d vulnscanner_db -f adapters/vulnstore_postgres/migrations/0001_initial.sql
psql -U vulnscanner -d vulnscanner_db -f adapters/vulnstore_postgres/migrations/0002_dynamic.sql
```

5. Example connection string:

```text
postgres://vulnscanner:YOUR_PASSWORD@localhost:5432/vulnscanner_db
```

## Windows (Installer)

1. Download and install PostgreSQL from the official installer.
2. During install, set a password for the `postgres` user.
3. Open `psql` (or use pgAdmin) and create a database/user:

```sql
CREATE USER vulnscanner WITH PASSWORD 'YOUR_PASSWORD';
CREATE DATABASE vulnscanner_db OWNER vulnscanner;
```

4. Run the migrations (from the repo root):

```sh
psql -U vulnscanner -d vulnscanner_db -f adapters/vulnstore_postgres/migrations/0001_initial.sql
psql -U vulnscanner -d vulnscanner_db -f adapters/vulnstore_postgres/migrations/0002_dynamic.sql
```

5. Example connection string:

```text
postgres://vulnscanner:YOUR_PASSWORD@localhost:5432/vulnscanner_db
```

## Notes

- Use the connection string with the CLI `--db` option.
- If you’re not in the repo root, use the absolute path to the migration files.
