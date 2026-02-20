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
`punch-bus` is a small utility inspired by [punch-q](https://github.com/sensepost/punch-q), designed to support security testing on Azure Service Bus. It is a reconnaissance and enumeration toolkit...

## Features
Using `punch-bus`, you can:
- **auth**        Test authentication and authorization permissions on Azure Service Bus namespaces
- **discover**    Enumerate and discover Azure Service Bus resources
- **enum**        Enumerate and recon Azure Service Bus namespaces
- **messages**    Sniff, dump, inject, and replay messages

## Installation
### Quick Install (Recommended)
`punch-bus` requires **go >=1.25.7** to install successfully. Run the following command:

```sh
go install -v github.com/NsovoBaloyi/punch-bus/cmd/punch-bus@latest
```
### Alternative Installation Methods
#### Docker
[![Docker Pulls](https://img.shields.io/docker/pulls/baloyi23/punch-bus)](https://hub.docker.com/r/baloyi23/punch-bus/) ![Docker Stars](https://img.shields.io/docker/stars/baloyi23/punch-bus) ![Docker Image Size](https://img.shields.io/docker/image-size/baloyi23/punch-bus)

Install or update `punch-bus`
```sh
docker pull :latest
```
To run `punch-bus`
```sh
docker run --rm -ti :latest -h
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

## Usage

```sh
punch-bus -h
```
## License
`punch-bus` is licensed under [MIT License](https://github.com/NsovoBaloyi/punch-bus/blob/main/LICENSE).
