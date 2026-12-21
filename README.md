# Cybersecurity and National Defence -- Technical Project

## Topic A -- Authorization Policy Engine

---

## Group Members
- Matilde Porciani -- s336841
- Areej Akhtar -- s339463
- Bora Sağlam -- s337290
- Edgübay Özel -- s308083
---

## Project Description

This project implements a policy-based authorization engine in Python.
The program reads input from a set of JSON files which are subjects, resources, policies, and access requests in this project. Each request is evaluated according to provided authorization policies and conditions such as role, clearance level, MFA requirement, ownership, and time restrictions and decides whether to permit or deny access. 

Specifically about the code, the subject attributes and requested action were first evaluated in order to determine the applicable policy, since some requests could match multiple policies. After identifying the appropriate policy, the resource attributes, ownership conditions, MFA requirements, and time restrictions were checked respectively. Finally, the authorization results were formatted and written to the expected JSON output structure.

After evaluating all requests, the program generates a JSON output file containing:
- Permit/Deny decisions
- Matched policy information
- Matched authorization conditions
- Request summary

---

## Project Structure


- `main.py`: main program for authorization engine implementation
- `input/`: contains input JSON files
  - `subjects.json`
  - `resources.json`
  - `policies.json`
  - `requests.json`
- `output.json`: generated authorization results
- `README.md`: project documentation
- `requirements.txt`: list of required Python libraries

---

## Python Version

Python 3.14.0

---

## Required Libraries

This project uses only the Python standard library.

Used libraries:
- `json`


---

## Creating a Virtual Environment
A virtual environment is recommended in order to install the project libraries in an isolated way.

### Linux / macOS
```bash
python -m venv .venv
source .venv/bin/activate
```

### Windows
```bash
python -m venv .venv
.venv\Scripts\activate
```

## How to Run

Run the following command:

```bash
python main.py
```

The program reads input files from the `input/` directory
and generates `output.json`.
