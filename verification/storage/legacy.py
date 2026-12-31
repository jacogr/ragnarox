# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Frozen RXC1 files made before changing shard assignment.

On 0218dca use verification/storage/custody.xlls through the first
successful split at second 101. End check.column there with
&ret @sqlite.close(~db). Run rx_custody on an empty path for each
geometry and base64 encode zlib.compress(path.read_bytes(), 9).
Both native optimization levels produced byte-identical databases.
"""

import base64
import zlib


ARCHIVES = {
    "tiny": (
        "eNrt2n1IE2EcB/A75zJsmy3LCnp5xNIZS1uWEGY156jZdHaebW7zZcKisDTWTJMoZ1ipqb1ZmRgRWoYa"
        "KYZZsKKB0FIT7Y8yCgkpDXpVULQyTaUMohf7o5fvh3s47u7h7ne/e3ju5bmIDcotZiPZlGTaZjATP2oq"
        "RdPUGkIoiuKOljH0UHH8avl7uJRP8Sn+cGWXEmpoAgAAAAAAAIBv0NJOM4VC2jLfbIjfajSlmlIdZIxc"
        "ysoJKw1SyokpVZRAgpSqIBLOKEKlTBRZL48S7xxZFaZiSVikUulN1Ap2nSqSJYxKrQgWkwiWUchY5+GX"
        "ep4/xZ/K83cRCwaRbQAAAAAAGM+icQzLMAW75T9OT5tjFyffe3+lzOocYZhlW/nA/ZY6dq3Iqr16u+N7"
        "243PF3zaHefHjkrT3AlH7lq/Oj628UZPdoPMbnBlXB9X7ReFNGQJ/KbEN2t5MzY3pnHDLEXLZBM9Ne23"
        "Q8jm/Urgn099V4zI7/2ODh8952Jtm4rXratar6/MLU/hlBVKO90ZjcNoPTJQ/6wn98Ez3a6nhT27+2WP"
        "7FTFzOVZixSTNJusHPXNFOKRJwhyV1mivFpJ08azte1HJUc8TuQXnOycIkidPC3mYFqRd0pSqUOO5EJJ"
        "tVOnTupf3B7ORr801WqtdXHRdcszNc5/dzvmiDkCPWscXeqXsXurmq73OZXn5Pub+W2H6p0qeL4Z1ur6"
        "Ja22rLRAC+Mo2OcZymhCJcM55o223PTX/SMpt58OGJ6lnzg1sr/Fkk9D5IT6PFZO/1x89IS3C2qity68"
        "ZttTndGeHfJhS8bgScM5n7i5vnmFNnt+c3kgNX5MHwDgjzF2M8vUGPkt4Tqu9M4Bt7vb9Pfci7sGIk3n"
        "PYTqrtKG5L5VxGegz+CZkt4dEN6buPTtldIiJTtXGKW3XT74vKPr1bw3Be8OI5sAAF/K1PCRBACA/7Fn"
        "5eJKAQC+DAAAwEjP6owkAAD85p4Vz6wAAL/f2F9RJFFhTZDvXMB3ebJH3nusRXdpnbnlhZ5bc4Q74FW5"
        "MljFf5h7vKK8aPaiFaLk+441ws7tmcJASnLmTc/0hF5b+yOkEgAAAAD+MR8Bl+hwJA=="
    ),
    "full": (
        "eNoLDvTJLElVSMsvyk0sUTBmEGBgZGRwUFBgYGBgBWImBgRgBGIWND4hwMqgN3cGL0gx/xIGIBoFo2AU"
        "jIJRMApGwSgYBaNgFIyCUTAKRgEOEMXILi4oyNgoX5KYlJNaVFFUweQc5OoY4qoQ4ujk46pQVKGRreDk"
        "4++kEBDk6esYFKng7RqpUwYR8vMPUfAL9fHRVAj3DPHwDw1RCPIP93TRUQgOCfJ0DuECdeq5tzHwTODe"
        "xq/D9380tEfBKBgFo2AUjIJRMApGwSgYbKAxgsWvqcglaUpT1zL5Cr6vD/qEtlaq/NzncCTzwjmdUx97"
        "rk/bFXqnnJB86isVsHHMxNnKyPiPmVKXs58t4KrhLfKJ/nVFKDQmbG2FUffye2x6Dl9Ls5mP/tzv0JLL"
        "4tcp40ypz5hUz+Uv5jt9ZY2uwVyltODC35t9F605GHSASTw/9JLZ7YhjDtacUBcprBK/0HckYqNanUsa"
        "/z3PiPIjJ79cq7mVK3td5XvEb14uoAI3473+ryZZBd/Pfe9XZBGzYnfujm0cjbq5U3k2bvyt4q1wZPvq"
        "0zfatk+4XOe79OPUkB9Xu3QKNux+zB0fIHBYwd+wQcFkb/mhdzwlqveb9KT9aot7DQLLhUz/7l8y/bZz"
        "5MbYCS0KmyLPOnBYMhiJm07V/99et9vqYvyWeTcU3O1lWB2+81oGK+ib73z5uD0lQjSi0GzymxrT3h33"
        "Jn07UjLV//3m958cf+YpbLj3odWTN1N7/n8Du/B7Hk1iZxfPuZa4oERd6Nu9q+V2HAo19+etEpT5omcU"
        "cGjhrQNtieZ9cdu/PTy38abmzxrVx1+nKzDrKj+32bhrco6E8abXhutffXLykHt6ncfkVesW5Ve+Etpb"
        "j2z5N78m4JnunLMVX4oW3tm+Y/rKe1MKM366tMuu2qUpynPqPiKeYRPHPEeOL5zGwijl39/y8DTPihqE"
        "ChQOduXIBqLIwKaeFfR7Hh2dn35P0+n7xtnfGBu6InOvpvwruMeu+nLCj7g1zx+9nM3q96O7c4K14ATh"
        "p1Yrrui4LpjjYRl0//SS0q9vt19aq8PMFxOSCjXtl3NI/cZzu3+wr+7uNyvhvdVzjH0Nj37Tvk3HDC4f"
        "7qyybQxi4WtW8w2K8DUMBbogAuhoAaC2AxcY+cD6u7dWgObMD2ieBXunQaT+Cji/eCPmyhlJyy2MFMt/"
        "Of9+TrrR+ZvnzXdwtCq5MHyyeDTpfG7RtLcSsxL7X21UAQDfD6Hl"
    ),
}


def restore(path, profile):
    """Start each test with both outstanding fork obligations."""
    path.write_bytes(zlib.decompress(base64.b64decode(ARCHIVES[profile], validate=True)))
