# NetSecure Auditor

NetSecure Auditor is a comprehensive, Python-based network security and reconnaissance tool designed for network auditing, device analysis, and active host discovery. Built with a sleek, responsive Dark Theme graphical user interface (GUI) using Tkinter, it utilizes advanced multithreading to ensure smooth execution, preventing any interface freezing or lag during heavy scanning processes.

## Key Features

* **Device Analysis:** Conducts an in-depth inspection of a specific target IP to retrieve the hostname, analyze network latency (RTT), resolve hardware MAC addresses, fingerprint potential device types based on hostnames, and perform a quick common-ports verification.
* **Port Scanner:** Performs an efficient scan across ports 1 to 1024. Features a real-time live progress tracker that dynamically updates the terminal interface, providing interactive visual feedback and eliminating any ambiguity regarding tool performance.
* **Network Discovery:** Scans the active local subnet (`/24`) to discover online hosts. Maps out the active network infrastructure dynamically by compiling IP addresses, hardware MAC addresses, and hostnames into a structured, cleanly aligned live table.
* **Instant Stop Process:** Includes a safe execution-termination module that instantly halts active threads and network socket operations upon user request, freeing up system resources safely.
* **GUI Process Lock:** Implements a strict operational state lock that automatically disables input fields, dropdown menus, and other operational buttons while a network process is actively running. This eliminates race conditions, thread collision, and UI crashes.
* **Automated Report Generation:** Automatically saves identified open port profiles into an organized text file formatted as `report_IP.txt` upon completion of any port scan.

## Prerequisites & Requirements

NetSecure Auditor relies on core Python networking libraries along with the `psutil` package for cross-platform network interface management.

* Python 3.x
* Operating system supporting standard network utilities (e.g., Windows, Linux/Unix).

## Installation & Setup

1. Clone the project repository to your local machine:
```bash
git clone [https://github.com/FaresMohamed6/NetSecure-Auditor.git](https://github.com/FaresMohamed6/NetSecure-Auditor.git)
cd NetSecure-Auditor

2. Install the necessary external dependencies using the provided requirements file:
'''bash
pip install -r requirements.txt

3. Launch the application:
'''bash
python NetSecure-Auditor.py

How To Use

    Select Interface: Choose your active network adapter from the dropdown list to pull local routing configurations.

    Define Target: Input your target IP address into the designated entry field.

    Execute: Click either Device Analysis, Port Scanner, or Network Discovery to start.

    Halt Process: Click the highlighted Stop Process button at any point during execution to abort operations instantly.

Developer Profile

    Name: Fares Mohamed

    Specialization: Network Security & Python Development

    Version: 1.0

    LinkedIn: 'linkedin.com/in/faresmohamed5'

    GitHub: 'github.com/FaresMohamed6'
