from setuptools import setup, find_packages

setup(
    name="kaarmic-auth-python",
    version="1.1.0",
    description="Official Python implementation of Kaarmic.Auth authentication library with zero-plaintext storage, dictionary expiry overrides, optimistic concurrency rotation, and atomic compensation rollback.",
    author="Krishna (Kaarmic Labs)",
    url="https://kaarmiclabs.com",
    packages=find_packages(exclude=["tests*"]),
    python_requires=">=3.9",
    keywords=[
        "authentication", "session-management", "jwt", "oauth2", 
        "security", "flask-auth", "django-auth", "token-revocation", 
        "reuse-attack-detection", "zero-plaintext"
    ],
    install_requires=[
        "Flask>=3.0.0",
        "pymongo>=4.6.1",
    ],
    extras_require={
        "test": [
            "pytest>=7.0.0",
        ]
    },
    classifiers=[
        "Programming Language :: Python :: 3",
        "License :: OSI Approved :: Apache Software License",
        "Operating System :: OS Independent",
    ],
    license="Apache License 2.0",
)
