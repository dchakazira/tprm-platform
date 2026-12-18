from flask.cli import FlaskGroup

from . import create_app

FlaskGroup(create_app=create_app, add_default_commands=False,
           help="Third-party risk management platform.").main(prog_name="python -m tprm")
