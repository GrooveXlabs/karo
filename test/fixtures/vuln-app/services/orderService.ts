import type { DatabaseSync } from 'node:sqlite';

export interface OrderRecord {
  id: number;
  owner_id: number;
  item: string;
  amount_cents: number;
  secret_note: string;
}

export function findOrderById(db: DatabaseSync, orderId: number): OrderRecord | undefined {
  return db.prepare('SELECT id, owner_id, item, amount_cents, secret_note FROM orders WHERE id = ?').get(orderId) as
    | OrderRecord
    | undefined;
}

export function listAllUsers(db: DatabaseSync): Array<{ id: number; username: string; role: string; email: string }> {
  return db.prepare('SELECT id, username, role, email FROM users ORDER BY id ASC').all() as Array<{
    id: number;
    username: string;
    role: string;
    email: string;
  }>;
}
