-- Remove the retired global-owner sentinel from per-machine routing policy.
-- Preserve every legitimate device-specific routing setting.
DELETE FROM machine_proxy_settings
WHERE machine_code = '__GLOBAL__';
