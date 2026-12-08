import { DatabaseSync } from 'node:sqlite';

export interface FixtureDb {
  db: DatabaseSync;
  close: () => void;
}

export function createFixtureDb(dbPath = ':memory:'): FixtureDb {
  const db = new DatabaseSync(dbPath);
  db.exec(`
    PRAGMA journal_mode = WAL;
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY,
      username TEXT NOT NULL UNIQUE,
      role TEXT NOT NULL,
      email TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS orders (
      id INTEGER PRIMARY KEY,
      owner_id INTEGER NOT NULL,
      item TEXT NOT NULL,
      amount_cents INTEGER NOT NULL,
      secret_note TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS items (
      id INTEGER PRIMARY KEY,
      name TEXT NOT NULL,
      category TEXT NOT NULL,
      price_cents INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS coupons (
      code TEXT PRIMARY KEY,
      uses_remaining INTEGER NOT NULL,
      discount_cents INTEGER NOT NULL
    );
  `);

  const userCount = (db.prepare('SELECT COUNT(*) AS c FROM users').get() as { c: number }).c;
  if (userCount === 0) {
    db.prepare('INSERT INTO users (id, username, role, email) VALUES (?, ?, ?, ?)').run(1, 'alice', 'user', 'alice@example.test');
    db.prepare('INSERT INTO users (id, username, role, email) VALUES (?, ?, ?, ?)').run(2, 'bob', 'user', 'bob@example.test');
    db.prepare('INSERT INTO users (id, username, role, email) VALUES (?, ?, ?, ?)').run(99, 'admin', 'admin', 'admin@example.test');

    db.prepare('INSERT INTO orders (id, owner_id, item, amount_cents, secret_note) VALUES (?, ?, ?, ?, ?)').run(101, 1, 'Security Audit Kit', 4900, 'alice-private-note');
    db.prepare('INSERT INTO orders (id, owner_id, item, amount_cents, secret_note) VALUES (?, ?, ?, ?, ?)').run(102, 2, 'Enterprise Key HSM', 99000, 'bob-confidential-idor-secret');

    db.prepare('INSERT INTO items (id, name, category, price_cents) VALUES (?, ?, ?, ?)').run(1, 'Widget Alpha', 'hardware', 1200);
    db.prepare('INSERT INTO items (id, name, category, price_cents) VALUES (?, ?, ?, ?)').run(2, 'Crypto Token', 'security', 4500);
    db.prepare('INSERT INTO items (id, name, category, price_cents) VALUES (?, ?, ?, ?)').run(3, 'Audit Ledger Guide', 'docs', 1900);

    db.prepare('INSERT INTO coupons (code, uses_remaining, discount_cents) VALUES (?, ?, ?)').run('WELCOME50', 1, 5000);
  }

  return {
    db,
    close: () => db.close(),
  };
}
