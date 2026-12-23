# social_oauth.py

from starlette.config import Config
from dotenv import load_dotenv
import os
from authlib.integrations.starlette_client import OAuth, OAuthError, StarletteOAuth2App
from typing import cast

load_dotenv(".env.development")

def getenv_str(key: str) -> str:
    value = os.getenv(key)
    if value is None:
        raise ValueError(f"Missing required environment variable: {key}")
    return value

config_data = {
    'GOOGLE_CLIENT_ID': getenv_str("GOOGLE_CLIENT_ID"),
    'GOOGLE_CLIENT_SECRET': getenv_str("GOOGLE_CLIENT_SECRET"),
    'GITHUB_CLIENT_ID': getenv_str("GITHUB_CLIENT_ID"),
    'GITHUB_CLIENT_SECRET': getenv_str("GITHUB_CLIENT_SECRET"),
}

config = Config(environ=config_data)
oauth = OAuth(config)

google = oauth.register(
    name='google',
    client_id=config_data['GOOGLE_CLIENT_ID'],
    client_secret=config_data['GOOGLE_CLIENT_SECRET'],
    server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
    client_kwargs={'scope': 'openid email profile'},
)

oauth_google = cast(StarletteOAuth2App, oauth.google)

# Optional GitHub if needed
oauth.register(
    name='github',
    client_id=config_data['GITHUB_CLIENT_ID'],
    client_secret=config_data['GITHUB_CLIENT_SECRET'],
    access_token_url="https://github.com/login/oauth/access_token",
    authorize_url="https://github.com/login/oauth/authorize",
    api_base_url="https://api.github.com/",
    client_kwargs={"scope": "user:email"},
)
