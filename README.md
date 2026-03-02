<h1 align="center">
    <img src="static/punch-bus-logo.png" alt="punch-bus" width="400px">
    <br>
</h1>

<h4 align="center">A small utility to test Azure Service Bus</h4>

<p align="center">
    <a href="#"><img src="https://img.shields.io/github/forks/NsovoBaloyi/punch-bus"/></a>
    <a href="#"><img src="https://img.shields.io/github/stars/NsovoBaloyi/punch-bus"/></a>
    <a href="https://opensource.org/licenses/MIT"><img src="https://img.shields.io/github/license/NsovoBaloyi/punch-bus"/></a>
    <a href="https://goreportcard.com/badge/github.com/NsovoBaloyi/punch-bus"><img src="https://goreportcard.com/badge/github.com/NsovoBaloyi/punch-bus"/></a>
    <a href="https://github.com/NsovoBaloyi/punch-bus/releases"><img src="https://img.shields.io/github/release/NsovoBaloyi/punch-bus"/></a>
    <a href="https://x.com/baloyi23"><img src="https://img.shields.io/twitter/follow/baloyi23"/></a>
</p>

<p align="center"> 
    <a href="#description">Description</a> |
    <a href="#features">Features</a> |
    <a href="#installation">Installation</a> |
    <a href="#usage">Usage</a> |
    <a href="#license">License</a>
</p>

---
## Description
`punch-bus` is a small utility inspired by [punch-q](https://github.com/sensepost/punch-q), designed to support security testing on Azure Service Bus. It is a toolkit for enumerating and exploring namespaces, sniffing and injecting messages, and discovering Azure Service Bus resources.

## Features
Using `punch-bus`, you can discover valid Azure Service Bus namespaces through wordlist enumeration, map out existing queues, topics, and subscriptions, validate authentication while assessing granular access permissions, and actively sniff, dump, inject, or replay messages to identify misconfigurations and manipulate messaging flows.

### Core Commands
| Command | Purpose | Example |
|---------|---------|---------|
| `auth` | Test authentication and authorization permissions on Azure Service Bus namespaces | `punch-bus --default-cred -n <namespace> auth test-perms` |
| `completion` | Generate the autocompletion script for the specified shell | `punch-bus completion bash \| xclip -selection clipboard` |
| `discover` | Enumerate and discover Azure Service Bus resources | `punch-bus --default-cred -n <namespace> discover all` |
| `enum` | Enumerate and recon Azure Service Bus namespaces | `punch-bus enum ns -m https -w wordlist.txt` |
| `messages` | Sniff, dump, inject, and replay messages | `punch-bus -c "Endpoint=sb://target.servicebus.windows.net/;SharedAccessKeyName=..." messages sniff -q <queue_name>` |
| `help` | Help about any command | `punch-bus help enum` |



## Installation
### Quick Install (Recommended)
`punch-bus` requires **go >=1.25.7** to install successfully. Run the following command:

```sh
go install -v github.com/NsovoBaloyi/punch-bus/cmd/punch-bus@latest
```
### Alternative Installation Methods
#### Docker
[![Docker Pulls](https://img.shields.io/docker/pulls/baloyi23/punch-bus)](https://hub.docker.com/r/baloyi23/punch-bus/) ![Docker Stars](https://img.shields.io/docker/stars/baloyi23/punch-bus) ![Docker Image Size](https://img.shields.io/docker/image-size/baloyi23/punch-bus)

Run existing `punch-bus` Docker image:
```sh
# Pull the latest image
docker pull baloyi23/punch-bus:latest

# Run punch-bus in Docker container
docker run --rm -ti baloyi23/punch-bus:latest -h
```

Alternatively, you can build the Docker image yourself:
```sh
# Clone the repository
git clone https://github.com/NsovoBaloyi/punch-bus.git
cd punch-bus

# Build the Docker image
docker build -t punch-bus:local .

# Run punch-bus in Docker container
docker run --rm -ti punch-bus:local -h
```

#### Prebuilt binaries
[![Releases](https://img.shields.io/github/release/NsovoBaloyi/punch-bus.svg)](https://github.com/NsovoBaloyi/punch-bus/releases) [![Releases](https://img.shields.io/github/downloads/NsovoBaloyi/punch-bus/total.svg)](https://github.com/NsovoBaloyi/punch-bus/releases)

The latest operating system specific packages can be [downloaded from here](https://github.com/NsovoBaloyi/punch-bus/releases/latest).

#### Build your own binary
```sh
git clone https://github.com/NsovoBaloyi/punch-bus.git
cd punch-bus
make
```

## Quick Start
The fastest way to use `punch-bus` is by exporting your target Azure environment variables, which the CLI will automatically detect for all commands:

```sh
export AZURE_SB_CONNECTION_STRING="Endpoint=sb://target.servicebus.windows.net/;SharedAccessKeyName=..."
# OR
export AZURE_CLIENT_ID="..."
export AZURE_CLIENT_SECRET="..."
export AZURE_TENANT_ID="..."

# 1. Start by discovering all queues and topics
punch-bus -n <namespace> discover all

# 2. Test your access rights against a specific queue
punch-bus -n <namespace> auth test-perms -q <queue_name>

# 3. Dump messages from the queue to a JSON file
punch-bus -n <namespace> messages dump -q <queue_name> --save dump.json

```

> **Tip:** If any command fails or hangs, append the `-v` (or `--verbose`) flag to see real-time DNS probing, HTTP status codes, and the exact Azure authentication method being attempted under the hood. 


## Usage

```plain
$ punch-bus -h

                           .__             ___.
______  __ __  ____   ____ |  |__          \_ |__  __ __  ______
\____ \|  |  \/    \_/ ___\|  |  \   ______ | __ \|  |  \/  ___/
|  |_> >  |  /   |  \  \___|   Y  \ /_____/ | \_\ \  |  /\___ \
|   __/|____/|___|  /\___  >___|  /         |___  /____//____  >
|__|              \/     \/     \/              \/           \/
	    	    	    v1.0.0

A small utility to test Azure Service Bus

Usage:
  punch-bus [flags]
  punch-bus [command]

Available Commands:
  auth        Authentication and authorization testing
  completion  Generate the autocompletion script for the specified shell
  discover    Enumerate and discover Azure Service Bus resources
  enum        Namespace enumeration and reconnaissance
  help        Help about any command
  messages    Sniff, dump, inject, and replay messages

Flags:
      --client-id string           AAD client/app ID
      --client-secret string       AAD client secret
  -c, --connection-string string   Full connection string
      --default-cred               Use DefaultAzureCredential
  -h, --help                       help for punch-bus
  -n, --namespace string           Azure Service Bus namespace
      --sas-key string             SAS key value
      --sas-key-name string        SAS policy name
      --tenant-id string           AAD tenant ID
  -v, --verbose                    Enable debug logging
      --version                    version for punch-bus

Use "punch-bus [command] --help" for more information about a command.
```

## License
`punch-bus` is licensed under [MIT License](https://github.com/NsovoBaloyi/punch-bus/blob/main/LICENSE).
