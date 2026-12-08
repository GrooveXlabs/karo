import type { DatabaseSync } from 'node:sqlite';

export interface CatalogItem {
  id: number;
  name: string;
  category: string;
  price_cents: number;
}

/** Intentionally vulnerable string-interpolated SQLite query when safeMode is false. */
export function searchCatalog(db: DatabaseSync, query: string, safeMode = false): CatalogItem[] {
  if (safeMode) {
    return db
      .prepare('SELECT id, name, category, price_cents FROM items WHERE name LIKE ? ORDER BY id ASC')
      .all(`%${query}%`) as unknown as CatalogItem[];
  }
  const sql = `SELECT id, name, category, price_cents FROM items WHERE name LIKE '%${query}%' ORDER BY id ASC`;
  return db.prepare(sql).all() as unknown as CatalogItem[];
}
