# Status

## Summary of Changes

- **`src/ares_api.py`**: Replaced the hardcoded SSH password literal in `vm_install()` with `os.environ.get('ARES_VM_PASSWORD')` (`os` was already imported) and updated the `AuthenticationException` error message to reference `ARES_VM_PASSWORD`. No other logic was modified.
- **`.gitignore`**: Verified `.env` is already ignored (present on line 131).
- **`.env.example`**: Added `.env.example` containing `ARES_VM_PASSWORD=` with no value.
