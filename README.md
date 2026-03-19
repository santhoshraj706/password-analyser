# Password Analyser

Checks password strength and whether it's been leaked in a data breach — without sending your actual password anywhere.

![Python](https://img.shields.io/badge/python-3.8+-blue?style=flat-square)
![Flask](https://img.shields.io/badge/flask-2.x-lightgrey?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-green?style=flat-square)

## Run it

```bash
git clone https://github.com/santhoshraj706/password-analyser.git
cd password-analyser
pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000`

## How the breach check works

Only the first 5 characters of a SHA-1 hash are sent to [HaveIBeenPwned](https://haveibeenpwned.com/API/v3#PwnedPasswords). The comparison happens locally — your password never leaves your machine.

## Stack

- Python + Flask
- HaveIBeenPwned Pwned Passwords API
- Vanilla JS frontend

## License

MIT — [@santhoshraj706](https://github.com/santhoshraj706)
