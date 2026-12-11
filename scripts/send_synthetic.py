"""합성 메시지를 큐에 직접 넣는다(작은 부하 시험용. 본 실험 스크립트는 3주차).

Event Grid 이벤트와 같은 모양의 메시지를 만들어 보낸다. subject는 안전한 상태의
실제 리소스를 가리키게 한다. 함수는 메시지를 믿지 않고 실제 설정을 조회하므로
결과는 no_risk가 된다.

실행:  python scripts/send_synthetic.py --count 30 --nsg vm-target-nsg
신원:  az login 한 내 계정 (네임스페이스에 Azure Service Bus Data Sender 필요)
"""
import argparse
import json
import uuid
from datetime import datetime, timezone

from _common import load_env, require

load_env()

from azure.identity import DefaultAzureCredential  # noqa: E402
from azure.servicebus import ServiceBusClient, ServiceBusMessage  # noqa: E402


def make_event(subscription: str, rg: str, nsg: str) -> dict:
    subject = (f"/subscriptions/{subscription}/resourceGroups/{rg}"
               f"/providers/Microsoft.Network/networkSecurityGroups/{nsg}")
    return {
        "id": str(uuid.uuid4()),
        "subject": subject,
        "eventType": "Microsoft.Resources.ResourceWriteSuccess",
        "eventTime": datetime.now(timezone.utc).isoformat(),
        "dataVersion": "2",
        "metadataVersion": "1",
        "data": {
            "loadTest": True,  # 이력에 부하 실험 표시로 남는다
            "operationName": "Microsoft.Network/networkSecurityGroups/write",
            "status": "Succeeded",
            "claims": {
                "idtyp": "app",
                "http://schemas.microsoft.com/identity/claims/objectidentifier":
                    "00000000-0000-0000-0000-000000000000",
            },
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--count", type=int, default=10, help="보낼 메시지 수")
    parser.add_argument("--nsg", required=True, help="안전한 상태의 NSG 이름")
    args = parser.parse_args()

    subscription = require("SUBSCRIPTION_ID")
    namespace = require("SERVICEBUS_NAMESPACE")
    queue = require("QUEUE_NAME")
    rg = require("TARGET_RG")

    client = ServiceBusClient(namespace, DefaultAzureCredential())
    sent = 0
    with client, client.get_queue_sender(queue) as sender:
        batch = sender.create_message_batch()
        for _ in range(args.count):
            message = ServiceBusMessage(
                json.dumps(make_event(subscription, rg, args.nsg)),
                content_type="application/json")
            try:
                batch.add_message(message)
            except ValueError:  # 묶음이 가득 차면 보내고 새로 만든다
                sender.send_messages(batch)
                batch = sender.create_message_batch()
                batch.add_message(message)
            sent += 1
        if len(batch) > 0:
            sender.send_messages(batch)

    print(f"{datetime.now().strftime('%H:%M:%S')} 합성 메시지 {sent}건을 {queue}에 넣었다.")


if __name__ == "__main__":
    main()
