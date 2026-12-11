"""보호 대상 스토리지에 올릴 가짜 데이터를 만든다. 전부 난수라 의미가 없다.

실행:  python scripts/make_fake_data.py
결과:  fake_data/ 폴더에 sample.txt, customers_fake.csv, orders_fake.csv
"""
import csv
import random
import string
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "fake_data"


def rand_word(n: int) -> str:
    return "".join(random.choices(string.ascii_lowercase, k=n))


def main() -> None:
    OUT.mkdir(exist_ok=True)

    (OUT / "sample.txt").write_text(
        "FAKE DATA - 시연용 가짜 파일입니다. 실제 정보가 아닙니다.\n"
        f"token={rand_word(24)}\n", encoding="utf-8")

    with open(OUT / "customers_fake.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["id", "name", "phone", "grade"])
        for i in range(1, 51):
            writer.writerow([i, f"user_{rand_word(6)}",
                             f"000-{random.randint(0, 9999):04d}-{random.randint(0, 9999):04d}",
                             random.choice("ABC")])

    with open(OUT / "orders_fake.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["order_id", "customer_id", "amount"])
        for i in range(1, 101):
            writer.writerow([f"O{i:05d}", random.randint(1, 50), random.randint(1000, 99000)])

    print(f"가짜 파일 3개를 만들었다: {OUT}")


if __name__ == "__main__":
    main()
