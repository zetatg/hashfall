"""hashfall: show how fast weak password hashes fall, and why slow ones don't.

Educational tool. It attacks hashes you make yourself, offline, to demonstrate why
MD5/SHA are a terrible way to store passwords and bcrypt-style slow hashes are not.
It has no way to attack anything over a network.
"""
__version__ = "1.0.0"
