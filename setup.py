#!/usr/bin/env python3

import os
from setuptools import setup, find_packages

from punchbus.__init__ import __version__

# Package Info

NAME = 'punch-bus'
ROOT = os.path.dirname(__file__)

CURRENT_PATH = os.path.abspath(os.path.dirname(__file__))

with open(os.path.join(CURRENT_PATH, 'requirements.txt'), 'r') as f:
    REQUIREMENTS = f.readlines()


setup(
    name=NAME,
    version=__version__,
    description='A small utility inspired by punch-q to play with Azure Service Bus',
    long_description_content_type='text/markdown',
    long_description=open('README.md').read(),
    author="Nsovo Baloyi",
    #author_email='',
    #license='',
    url='https://github.com/NsovoBaloyi/punch-bus',
    ##download_url='https://github.com/NsovoBaloyi/punch-bus/archive/' + __version__ + '.tar.gz',
    keywords=['azure', 'service bus', 'security'],
    packages=find_packages(),
    python_requires=">=3.9",
    install_requires=REQUIREMENTS,
    entry_points={
        "console_scripts": [
            "punch-bus=punchbus.cli:main",
        ],
    },
)