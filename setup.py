from setuptools import setup, find_packages

setup(
    name="nfc-emv-toolkit",
    version="0.1",
    packages=find_packages() + ['plugins'],  # Add 'plugins' explicitly
    install_requires=["protobuf", "pyyaml"],
    entry_points={
        "console_scripts": [
            "nfc-tool=nfc_emv.cli:main",  # Updated to nfc_emv.cli
        ]
    }
)