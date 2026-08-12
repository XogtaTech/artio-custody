      01  OG-REC.
          05  OG-ID       PIC 9(4).
          05  OG-ADDR.
              10  OG-STREET   PIC X(12).
              10  OG-ZIP      PIC 9(5).
          05  OG-CODES    PIC X(3) OCCURS 4 TIMES.
          05  OG-AMTS     PIC S9(5)V99 COMP-3 OCCURS 3 TIMES.
