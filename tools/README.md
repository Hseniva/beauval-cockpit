# Login for the cockpit

`index.html` is the cockpit encrypted with AES-256-GCM (key from PBKDF2-SHA256, 250k rounds).
The page only shows a login form until the right username and password are entered.
Credentials are not stored anywhere in this repo.

Edit the cockpit:

```
export COCKPIT_USER=... COCKPIT_PASS=...
node tools/lock.mjs unlock index.html > /tmp/source.html   # decrypt
# edit /tmp/source.html
node tools/lock.mjs lock /tmp/source.html > index.html      # re-encrypt
```

Changing the password: unlock with the old one, lock with the new one.
