ALTER TABLE test_results ADD COLUMN tcping_error TEXT NOT NULL DEFAULT '';
ALTER TABLE test_results ADD COLUMN delay_error TEXT NOT NULL DEFAULT '';
ALTER TABLE test_results ADD COLUMN speed_error TEXT NOT NULL DEFAULT '';
