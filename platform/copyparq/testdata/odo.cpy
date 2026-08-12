      01  ODO-REC.
          05  ODO-COUNT  PIC 9(2).
          05  ODO-ITEM   OCCURS 1 TO 5 TIMES DEPENDING ON ODO-COUNT.
              10  ODO-CODE  PIC X(3).
              10  ODO-QTY   PIC 9(4) COMP-3.
