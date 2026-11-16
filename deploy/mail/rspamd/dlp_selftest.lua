-- Loads the DLP detectors without registering the rspamd symbol and runs the detector vectors.
--   docker exec mailplatform-rspamd rspamadm lua /path/dlp_selftest.lua
_G.DLP_NO_REGISTER = true
local path = os.getenv("DLP_LUA") or "/tmp/dlp.lua"
local M = dofile(path)
os.exit(M.selftest() and 0 or 1)
