#pragma once

// Hide this module's injection traces from the target process:
// - remap file-backed /data/adb mappings (module + libzygisk) to anonymous memory
// - filter hidden entries out of dl_iterate_phdr results
void stealth_hide_injection();
