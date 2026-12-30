# mongi-release
몽이 다이어리 새 버전을 서버로 보내는 저장소입니다. 서버가 서명을 확인한 뒤 보호자의 승인을 기다립니다. server-숫자.py는 서버 프로그램이고, 승인된 뒤에만 쓰입니다.

서버 설치와 갱신 (구글 클라우드 SSH 창에 한 줄 붙여넣기)

```
curl -fsSL https://raw.githubusercontent.com/geunholim1004/mongi-release/main/mongi-setup.sh -o mongi-setup.sh && bash mongi-setup.sh
```
