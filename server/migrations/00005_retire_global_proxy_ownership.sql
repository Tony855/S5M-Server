-- Retire the legacy global proxy owner.
-- Preserve every proxy row and all of its fields; convert only its ownership
-- marker to the existing empty-string unbound/staging state. This is safe to
-- execute repeatedly and never copies or auto-binds a proxy to any device.
UPDATE proxies
SET machine_code = ''
WHERE machine_code = '__GLOBAL__';
