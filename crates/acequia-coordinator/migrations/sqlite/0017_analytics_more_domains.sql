-- The exit-node and inventory levels of the analytics settings.
--
-- exit and inventory: 0 off, 1 on. *_from: Unix seconds from which the
-- level applies (a rise starts at the next full hour, a lowering at
-- once). Rows written before these domains existed collected neither.

ALTER TABLE analytics_settings ADD COLUMN exit INTEGER NOT NULL DEFAULT 0
    CHECK (exit IN (0, 1));
ALTER TABLE analytics_settings ADD COLUMN inventory INTEGER NOT NULL DEFAULT 0
    CHECK (inventory IN (0, 1));
ALTER TABLE analytics_settings ADD COLUMN exit_from INTEGER NOT NULL DEFAULT 0;
ALTER TABLE analytics_settings ADD COLUMN inventory_from INTEGER NOT NULL DEFAULT 0;
