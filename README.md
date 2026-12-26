# APIron — Linux and Windows

Use Python 3.11 or newer. The first setup needs internet access to install packages.
Clone this repository before running the scripts. The supplied SQLite database
contains synthetic demonstration data. Screenshots and video are held from the
initial public upload pending review and redaction.

## Linux (Ubuntu / Debian)

```bash
sudo apt update
sudo apt install python3 python3-venv python3-pip git
git clone https://github.com/NotFadiDahbour/APIron.git
cd APIron
bash setup_linux.sh
bash run_linux.sh v2
```

To run v1, use another terminal in the same folder:

```bash
bash run_linux.sh v1
```

## Windows 10 / 11

Install Python 3.11 or newer from python.org. Enable “Add Python to PATH”.
Clone or download this repository. Open PowerShell inside the APIron folder:

```powershell
.\setup_windows.bat
.\run_windows.bat v2
```

To run v1, open another terminal in the same folder:

```powershell
.\run_windows.bat v1
```

The same .bat files work in Command Prompt. Setup failures are shown in the terminal.

## Addresses and accounts

- v1: http://127.0.0.1:5000
- v2: https://127.0.0.1:5443
- Username: fadi
- v1 password: fadi
- v2 password: fadifadi

Use Postman or curl; the project has no graphical interface. Stop with Ctrl+C.
For HTTPS, trust the generated cert.pem in your client, or use curl --cacert cert.pem.
The self-signed certificate is for localhost and 127.0.0.1.

Setup creates a separate virtual environment for each operating system,
a fresh TLS certificate/key, and a persistent random JWT secret in .jwt_secret.
It preserves existing certificate/key pairs and a nonempty secret on repeated runs.
The launchers also respect an existing JWT_SECRET environment variable.
Keep key.pem and .jwt_secret private. If transferring the project to another OS,
run that OS's setup script; virtual environments cannot be copied between systems.
Both servers bind to localhost, matching the original application.

Linux setup, launch, login and profile retrieval were verified on Linux with Python 3.12.
Windows batch scripts are provided but have not been executed on a Windows machine.

## Team Contributions

APIron is a university team project. Responsibilities were:

| Team member | Contribution |
| --- | --- |
| Wesam | Developed the intentionally vulnerable V1 API and explained its weaknesses. |
| Alaa | Developed the secured V2 API and its security controls; created the diagrams. |
| Khaled | Worked on the database and SQL injection testing; created evidence jointly with Fadi. |
| Fadi | Performed Postman security testing, analyzed results, and worked on documentation; created the testing screenshots and evidence jointly with Khaled. |

Fadi is uploading this repository using his own GitHub account on behalf of the
team. The other team members do not have GitHub accounts. The initial import
commits group the supplied files by responsibility; they do not represent the
original development timeline. Commit authorship identifies the uploader, while
this section credits each member's actual work. Shared files are not attributed
to an individual without confirmation.

## Demonstration data and evidence

The supplied accounts, credentials, and database records are synthetic university
project data. Use these accounts only for the local demonstration.

`Testing Screenshots/` (Fadi) and `Evidence/` (Fadi and Khaled) are retained locally
but excluded from this initial public import. Some screenshots expose demonstration
tokens, and the evidence video awaits review. Their omission does not change the
contribution credits above.
