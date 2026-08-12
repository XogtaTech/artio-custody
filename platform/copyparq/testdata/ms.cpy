      01  MS-REC.
          05  MS-TYPE     PIC X.
          05  MS-COMPANY.
              10  MS-CNAME  PIC X(6).
              10  MS-CID    PIC 9(4).
          05  MS-PERSON  REDEFINES MS-COMPANY.
              10  MS-PNAME  PIC X(4).
              10  MS-PAGE   PIC 9(2).
