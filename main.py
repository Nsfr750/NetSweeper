#!/usr/bin/env python3
"""Entry point di NetSweeper: delega a ``net_sweeper.main()``.

Uso::

    python main.py            # GUI
    python main.py --cli --targets 192.168.1.0/24 --out risultato.json
"""

from net_sweeper import main

if __name__ == "__main__":
    main()
