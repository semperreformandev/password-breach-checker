# Glossary

This file explains technical terms used in this project in plain English.

## API

An API is a way for one program to talk to another program or service. In this project, the script talks to the Have I Been Pwned Pwned Passwords API.

## Argument

An argument is a value you pass into a function or a command. In `python password_checker.py mypassword`, `mypassword` is a command-line argument.

## Argparse

`argparse` is a Python module that helps scripts read command-line input in a clear and structured way.

## Breach Count

The number that shows how many times a password hash appeared in the breach dataset returned by the API.

## Class

A class is a Python blueprint for creating objects. In this project, `PasswordCheckError` is a small custom class used for clear error reporting.

## CLI

CLI means command-line interface. It is a program you run from the terminal by typing commands.

## Exception

An exception is an error that Python can raise while a program is running. You can catch exceptions to show friendly messages instead of crashing.

## Function

A function is a reusable block of code that does one job. For example, `build_hash_prefix_and_suffix()` hashes a password and splits the result.

## Hash

A hash is a fixed-length output created from input text or data. In this project, a password is turned into a SHA-1 hash before any network request is made.

## Hash Prefix

The first 5 characters of the SHA-1 hash. Only this short prefix is sent to the API.

## Hash Suffix

The remaining 35 characters of the SHA-1 hash. This part stays local and is compared on your machine.

## hashlib

`hashlib` is a built-in Python module used for hashing data.

## Import

An import brings code from another Python module into your script so you can use it.

## K-Anonymity

K-anonymity is a privacy idea where one item is hidden inside a group. In this project, your exact password is hidden inside a crowd because only the first 5 characters of the hash are sent.

## Library

A library is code written so other programs can use it. The `requests` library helps Python make HTTP requests more easily.

## Mock

A mock is a fake object used in tests. It lets you test code behavior without making real network requests.

## Module

A module is a Python file that contains code you can import and use.

## Requests

`requests` is a popular third-party Python library for making HTTP requests.

## Response

A response is what a server sends back after your program makes a request.

## SHA-1

SHA-1 is a hashing algorithm. In this project, it is used only because the Pwned Passwords API requires it for range lookups. It should not be used for storing passwords in real applications.

## Status Code

A status code is a number that tells you how an HTTP request went. For example, `200` means success.

## Unit Test

A unit test checks one small piece of code at a time to make sure it behaves as expected.
