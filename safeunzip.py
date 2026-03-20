import os
import zipfile
import argparse
from charset_normalizer import from_bytes

def preview_filenames(zf, encoding, combined_raw_bytes_list):
    """用指定编码解码文件名，返回预览列表"""
    previews = []
    for raw_bytes in combined_raw_bytes_list:
        try:
            previews.append(raw_bytes.decode(encoding))
        except (UnicodeDecodeError, LookupError):
            previews.append(raw_bytes.decode(encoding, errors='replace'))
    return previews

def safe_unzip(zip_path, extract_to):
    """
    安全解压 ZIP 文件：
    1. 拼接所有 raw bytes 检测全局编码。
    2. 展示置信度前十的编码候选，附带解码预览，供用户选择。
    3. 自动剥离单层根目录 (避免嵌套文件夹)。
    4. 防止目录遍历攻击 (Zip Slip)。
    """
    if not os.path.exists(extract_to):
        os.makedirs(extract_to)

    try:
        with zipfile.ZipFile(zip_path, 'r') as zf:

            # --- 第 1 步：收集所有非 UTF-8 的文件名 bytes ---
            combined_raw_bytes = bytearray()
            raw_bytes_list = []  # 每个文件名的独立 raw bytes
            has_non_utf8 = False

            for info in zf.infolist():
                is_utf8 = info.flag_bits & 0x800
                if not is_utf8:
                    try:
                        raw_bytes = info.filename.encode('cp437')
                        combined_raw_bytes.extend(raw_bytes + b'\n')
                        raw_bytes_list.append(raw_bytes)
                        has_non_utf8 = True
                    except UnicodeEncodeError:
                        pass

            # --- 第 2 步：全局探测编码，展示前 10 个候选 ---
            global_encoding = 'utf-8'  # 默认后备编码
            if has_non_utf8 and combined_raw_bytes:
                results = from_bytes(bytes(combined_raw_bytes))
                candidates = list(results)

                if candidates:
                    # 取前 10 个候选
                    top_n = candidates[:10]

                    print("\n" + "=" * 70)
                    print("🔍 检测到以下编码候选（按置信度从高到低排列）：")
                    print("=" * 70)

                    # 取最多 5 个文件名用于预览
                    preview_raw = raw_bytes_list[:5]

                    for idx, match in enumerate(top_n, 1):
                        enc = match.encoding
                        confidence = 1.0 - match.chaos  # chaos 越低置信度越高
                        previews = preview_filenames(zf, enc, preview_raw)
                        preview_str = " | ".join(previews)

                        print(f"\n  [{idx:>2}] 编码: {enc:<20} 置信度: {confidence:.2%}")
                        print(f"       预览: {preview_str}")

                    print("\n" + "-" * 70)
                    print(f"  [ 0] 使用默认 utf-8")
                    print("-" * 70)

                    while True:
                        choice = input("\n请输入编号选择编码 (直接回车选择第 1 个): ").strip()
                        if choice == "":
                            choice_idx = 1
                        else:
                            try:
                                choice_idx = int(choice)
                            except ValueError:
                                print("⚠️ 请输入有效的数字编号。")
                                continue

                        if choice_idx == 0:
                            global_encoding = 'utf-8'
                            print(f"\n✅ 已选择编码: utf-8 (默认)")
                            break
                        elif 1 <= choice_idx <= len(top_n):
                            global_encoding = top_n[choice_idx - 1].encoding
                            confidence = 1.0 - top_n[choice_idx - 1].chaos
                            print(f"\n✅ 已选择编码: {global_encoding} (置信度: {confidence:.2%})")
                            break
                        else:
                            print(f"⚠️ 请输入 0 ~ {len(top_n)} 之间的数字。")
                else:
                    print("⚠️ 无法准确推断全局编码，将尝试使用 utf-8 fallback。")

            # --- 第 2.5 步：解析所有文件名并检测单根目录结构 ---
            decoded_files = []  # 存储 (info, 真实文件名)
            for info in zf.infolist():
                is_utf8 = info.flag_bits & 0x800
                if is_utf8:
                    filename = info.filename
                else:
                    try:
                        raw_bytes = info.filename.encode('cp437')
                        filename = raw_bytes.decode(global_encoding)
                    except (UnicodeEncodeError, UnicodeDecodeError):
                        raw_bytes = info.filename.encode('cp437', 'ignore')
                        filename = raw_bytes.decode('utf-8', 'replace')
                decoded_files.append((info, filename))

            # 判断是否只有一个根目录
            top_level_elements = set(f.split('/')[0] for _, f in decoded_files if f)
            prefix_to_strip = ""

            if len(top_level_elements) == 1:
                root_name = top_level_elements.pop()
                is_dir = any(f.startswith(root_name + '/') for _, f in decoded_files)
                if is_dir:
                    prefix_to_strip = root_name + '/'
                    print(f"📁 检测到单根目录结构 '{root_name}'，将直接解压其内容到目标文件夹。")

            # --- 第 3 步：执行解压 ---
            extract_dir_abs = os.path.abspath(extract_to) + os.sep

            for info, filename in decoded_files:

                # 剥离根目录前缀
                if prefix_to_strip and filename.startswith(prefix_to_strip):
                    filename = filename[len(prefix_to_strip):]

                if not filename:
                    continue

                # --- 安全检查：防御 Zip Slip 漏洞 ---
                target_path = os.path.abspath(os.path.join(extract_to, filename))

                if not target_path.startswith(extract_dir_abs):
                    print(f"⚠️ 警告: 发现不安全的文件路径 (可能为恶意构造)，已跳过 -> {filename}")
                    continue

                # --- 写入文件 ---
                if info.is_dir() or filename.endswith('/'):
                    os.makedirs(target_path, exist_ok=True)
                else:
                    os.makedirs(os.path.dirname(target_path), exist_ok=True)
                    with zf.open(info) as source, open(target_path, "wb") as target:
                        target.write(source.read())

            print(f"\n✅ 成功解压 '{zip_path}' 到 '{extract_to}'")

    except zipfile.BadZipFile:
        print(f"❌ 错误: '{zip_path}' 不是一个有效的 ZIP 文件。")
    except Exception as e:
        print(f"❌ 解压过程中发生错误: {e}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="安全解压 ZIP 文件，采用全局编码探测并自动展平单层嵌套文件夹。")
    parser.add_argument("zip_file", help="要解压的 ZIP 文件路径")
    parser.add_argument("-d", "--dest", help="解压目标目录 (默认: 当前目录下的同名文件夹)", default=None)

    args = parser.parse_args()

    if args.dest is None:
        base_name = os.path.splitext(os.path.basename(args.zip_file))[0]
        args.dest = os.path.join(os.path.dirname(args.zip_file) or ".", base_name)

    safe_unzip(args.zip_file, args.dest)