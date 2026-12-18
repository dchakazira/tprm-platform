"""Entry point for a production server: waitress-serve --listen=127.0.0.1:8000 wsgi:app"""

from tprm import create_app

app = create_app()
