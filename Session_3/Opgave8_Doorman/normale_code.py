

import requests


# for i in range(50000, 65000):
#     try:
#         url = f'http://cns-test.idlab.uantwerpen.be:{i}/knock/9003'
#         print(requests.get(url))
#         print(i)
#     except: continue


for i in (9001, 9002, 9003):
    try:
        url = f'http://cns-test.idlab.uantwerpen.be:50023/knock/{i}'
        print(requests.get(url))
        print(i)
    except: continue

url2 = f'http://cns-test.idlab.uantwerpen.be:50023/flag'
print(requests.get(url2).text)
print(requests.post(url2))