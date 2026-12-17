# mac-duplicate-finder

Find duplicate files and verify ZIP extractions without deleting anything. 下载目录里有压缩包和解压文件夹，想确认每个文件的内容是否一致时使用。

```sh
python3 mac_duplicate_finder.py ~/Downloads
python3 mac_duplicate_finder.py ~/Downloads --min-bytes 1
python3 mac_duplicate_finder.py ~/Downloads --zip ~/Downloads/photos.zip
```

普通扫描先按字节数分组，只对大小相同的文件计算 SHA-256，默认最小 64 KiB。跳过软链接，硬链接只计一次。输出相对路径，不做删除。相同内容可能属于不同项目，不代表多余，文件系统共享存储也会影响实际占用。

ZIP 模式的目录应当对应压缩包内部的根路径。逐个比对普通成员的路径、大小与内容，不解压，不检查多出的文件、空目录、权限或时间戳。缺少文件、重复路径、内容不符、加密包或不支持的链接会中止检查并返回非零退出码。只检查可信的本地文件，扫描期间避免改动。

## 运行与检查

在安装了 Python 3.11+ 和 pipx 的机器上，可直接从 GitHub 安装。

```sh
pipx install git+https://github.com/Zhangs-11/mac-duplicate-finder.git
mac-duplicate-finder --help
```

需要 Python 3.11 或更新版本。下载源码并进入目录后，可直接运行以下命令。

```sh
python3 mac_duplicate_finder.py --help
python3 -m unittest -v
```

也可以用 `pipx install .` 安装命令 `mac-duplicate-finder`。提交问题前请去掉报告中的本机路径、主机名和个人信息。
