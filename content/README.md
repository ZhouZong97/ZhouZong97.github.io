# content/ 目录说明

本目录按 **Page Bundle（文图同目录）** 层级组织文章，便于长期维护：

```text
content/
└── <年份>/
    └── <文章id>/
        ├── article.json   # 文章元数据与正文块
        └── 01.webp ...    # 本文配图（在 article.json 中直接写相对文件名）
```

## 新增或删除文章

1. 在对应年份目录下新增（或删除）`<文章id>/` 文件夹；
2. 在仓库根目录执行索引构建脚本：

```bash
python3 scripts/build_tutorials.py
```

脚本会自动校验必填字段、文章 ID 唯一性及每张相对路径配图是否存在，并更新 `data/tutorials.json`。
