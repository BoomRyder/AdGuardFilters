import re
import os
from typing import List

from loguru import logger

class Rule(object):
    def __init__(self, name:str, type:str, url:str, latest:str, update:bool=False):
        self.name = name
        # GitHub 会改写资源名里的撇号，上传时会被判定为歧义文件
        safeName = self.name.replace(' ', '_')
        for apostrophe in ("'", "\u2018", "\u2019"):
            safeName = safeName.replace(apostrophe, '')
        self.filename = safeName + '.txt'
        self.type = type
        self.url = url
        self.latest = latest
        self.update = update

# redme文件操作
class ReadMe(object):
    def __init__(self, filename:str):
        self.filename = filename
        self.ruleList:List[Rule] = []
        self.repo = "BoomRyder/AdGuardFilters"
        self.proxyList = [
            "",
            "https://gh-proxy.com",
            "https://ghfast.top",
            "https://github.boki.moe"
        ]

    def getRules(self) -> List[Rule]:
        logger.info("resolve readme...")
        self.ruleList = []
        with open(self.filename, "r", encoding="utf-8") as f:
            for line in f:
                line = line.replace('\r', '').replace('\n', '')
                if line.find('|')==0 and line.rfind('|')==len(line)-1:
                    rule = list(map(lambda x: x.strip(), line[1:-1].split('|')))
                    if rule[2].find('(') > 0 and rule[2].find(')') > 0 and rule[1].find('(') < 0:
                        url = rule[2][rule[2].find('(')+1:rule[2].find(')')]
                        matchObj1 = re.match(r'(http|https)://[\w\-_]+(\.[\w\-_]+)+([\w\-\.,@?^=%&:/~\+#]*[\w\-\@?^=%&/~\+#])?', url)
                        if matchObj1:
                            self.ruleList.append(Rule(rule[0], rule[1], url, rule[-1]))
        return self.ruleList

    def getRulesNames(self) -> str:
        names = ""

        for rule in self.ruleList:
            names += rule.name + '、'

        return names[:-1]

    def setRules(self, ruleList:List[Rule]):
        self.ruleList = ruleList

    def __subscribeLink(self, fileName:str, tag:str, url:str=None):
        link = ""

        if tag == "rule":
            link += " [原始链接](https://raw.githubusercontent.com/%s/dist/%s) |" % (self.repo, fileName)

            for i in range(1, len(self.proxyList)):
                proxy = self.proxyList[i]
                link += " [加速链接%d](%s/https://raw.githubusercontent.com/%s/dist/%s) |" % (i, proxy, self.repo, fileName)
        else:
            if url:
                link += " [原始链接](%s) |" % (url)
            else:
                link += " [原始链接](https://github.com/%s/releases/download/%s/%s) |" % (self.repo, tag, fileName)

            for i in range(1, len(self.proxyList)):
                proxy = self.proxyList[i]
                link += " [加速链接%d](%s/https://github.com/%s/releases/download/%s/%s) |" % (i, proxy, self.repo, tag, fileName)

        return link

    def regenerate(self):
        logger.info("regenerate readme...")
        if os.path.exists(self.filename):
            os.remove(self.filename)

        with open(self.filename, 'a', encoding='utf-8', newline='\n') as f:
            f.write("# AdGuard Filters\n")
            f.write("从 [217heidai/adblockfilters](https://github.com/217heidai/adblockfilters) fork，按个人使用调整。大约每 12 小时合并一次。\n")
            f.write("\n")

            f.write("## 订阅\n")
            f.write("- AdGuard Home 用规则1。条数超限时改用规则1'。\n")
            f.write("- AdGuard 浏览器插件用规则1 + 规则2。条数超限时改用对应的 Lite。\n")
            f.write("- 规则1' / 规则2' 只拦截国内域名，体积更小。\n")
            f.write("- 生成结果在 `dist` 分支，并同步到 Releases。加速可用 gh-proxy.com、ghfast.top、github.boki.moe。\n")
            f.write("\n")
            tmp = "| 规则 | 原始链接 |"
            for i in range(1, len(self.proxyList)):
                tmp += " 加速链接%d |" % (i)
            tmp += " 适配说明 |\n"
            f.write(tmp)
            tmp = "|" + ":-|" * ( 2 + len(self.proxyList)) + "\n"
            f.write(tmp)
            f.write("| 规则1 |" + self.__subscribeLink("adblockdns.txt", "rule") + " AdGuard、AdGuard Home 等 |\n")
            f.write("| 规则1' |" + self.__subscribeLink("adblockdnslite.txt", "rule") + " AdGuard、AdGuard Home 等 |\n")
            f.write("| 规则2 |" + self.__subscribeLink("adblockfilters.txt", "rule") + " AdGuard 等 |\n")
            f.write("| 规则2' |" + self.__subscribeLink("adblockfilterslite.txt", "rule") + " AdGuard 等 |\n")
            f.write("\n")

            f.write("## 维护\n")
            f.write("- 从上游拉取规则，合并去重，并去掉已无法解析的域名。\n")
            f.write("- 只维护规则1和规则2，并保留 anti-AD、NEO DEV HOST。\n")
            f.write("- 误拦的域名写入 `rules/white.txt`，一行一个。\n")
            f.write("\n")

            f.write("## 上游规则源\n")
            f.write("在上游列表之外加回 [anti-AD](https://github.com/privacy-protection-tools/anti-AD) 与 [NEO DEV HOST](https://github.com/neodevpro/neodevhost)。NEO 的 lite_adblocker 已不存在，使用 adblocker。\n")
            f.write("\n")

            tmp = "| 规则 | 类型 | 原始链接 |"
            for i in range(1, len(self.proxyList)):
                tmp += " 加速链接%d |" % (i)
            tmp += " 更新日期 |\n"
            f.write(tmp)
            tmp = "|" + ":-|" * ( 2 + len(self.proxyList) + 1) + "\n"
            f.write(tmp)
            for rule in self.ruleList:
                f.write("| %s | %s |%s %s |\n" % (rule.name, rule.type, self.__subscribeLink(rule.filename, "source", rule.url), rule.latest))
            f.write("\n")
