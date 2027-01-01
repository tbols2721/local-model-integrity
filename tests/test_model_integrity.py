import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import model_integrity as m

ENTRY = Path(__file__).resolve().parents[1] / "model_integrity.py"


class IntegrityTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.base = Path(folder.name)
        self.root = self.base / "snapshot"
        self.root.mkdir()
        self.manifest = self.base / "manifest.json"
        (self.root / "nested").mkdir()
        # Deliberately inert synthetic bytes, NOT valid safetensors.
        self.data = {
            "config.json": b'{"synthetic":true}',
            "nested/model-00.safetensors": b"synthetic shard zero",
            "nested/model-01.safetensors": b"synthetic shard one",
            "model.safetensors.index.json": b'{"weight_map":{"a":"nested/model-00.safetensors","b":"nested/model-01.safetensors"}}',
        }
        files = {}
        for name, data in self.data.items():
            (self.root / name).write_bytes(data)
            digest = hashlib.sha256(data).hexdigest()
            role = "weights" if name.endswith(".safetensors") else "metadata"
            blob = m.standard_lfs_pointer(len(data), digest) if role == "weights" else data
            files[name]={"role":role,"sha256":digest,"size":len(data),"git_blob_sha1":m.git_blob_sha1(len(blob),blob)}
        self.value={"schema":1,"revision":"a"*40,"index":"model.safetensors.index.json","files":files}
        self.save()

    def save(self):
        self.manifest.write_text(json.dumps(self.value),encoding="utf8")

    def verify(self, full=False):
        self.save()
        return m.verify(self.root,m.read_manifest(self.manifest),full)

    def command(self,*extra):
        return subprocess.run([sys.executable,str(ENTRY),"--root",str(self.root),
                              "--manifest",str(self.manifest),*extra],capture_output=True,text=True,timeout=10)

    def test_metadata_mode_never_hashes_weights(self):
        original=m.hash_file
        with patch.object(m,"hash_file",wraps=original) as tracked:
            result=self.verify()
        self.assertEqual(tracked.call_count,2)
        for call in tracked.call_args_list:
            self.assertEqual(call.args[3]["role"],"metadata")
        self.assertEqual(result["weight_payload_hashes_not_checked"],2)
        self.assertEqual(result["weight_payload_hashes_checked"],0)
        self.assertEqual(result["index_tensor_entries"],2)
        self.assertFalse(result["manifest_authenticity_established"])
        self.assertFalse(result["tensor_layout_validated"])

    def test_full_and_cli(self):
        for args, count in [((),0),(("--full",),2)]:
            result=self.command(*args)
            self.assertEqual(result.returncode,0,result.stderr)
            value=json.loads(result.stdout)
            self.assertEqual(value["weight_payload_hashes_checked"],count)
            self.assertEqual(value["files_present_at_declared_size"],4)
        self.assertFalse(self.verify(full=True)["model_executed"])

    def test_same_size_weight_tampering_only_detected_in_full_mode(self):
        shard=self.root/"nested/model-00.safetensors"
        shard.write_bytes(b"X"*len(self.data["nested/model-00.safetensors"]))
        self.assertEqual(self.verify()["weight_payload_hashes_not_checked"],2)
        with self.assertRaisesRegex(m.VerificationError,"SHA-256 mismatch"):
            self.verify(full=True)

    def test_metadata_hash_mismatch_and_cli_no_output(self):
        file=self.root/"config.json"
        file.write_bytes(b"x"*len(self.data["config.json"]))
        with self.assertRaisesRegex(m.VerificationError,"SHA-256 mismatch"):
            self.verify()
        result=self.command()
        self.assertEqual(result.returncode,1)
        self.assertEqual(result.stdout,"")
        self.assertNotIn("synthetic",result.stderr)

    def test_size_missing_and_extra_file(self):
        shard=self.root/"nested/model-00.safetensors"
        shard.write_bytes(b"x")
        with self.assertRaisesRegex(m.VerificationError,"size mismatch"):
            self.verify()
        shard.unlink()
        with self.assertRaisesRegex(m.VerificationError,"missing"):
            self.verify()
        shard.write_bytes(self.data["nested/model-00.safetensors"])
        (self.root/"extra.txt").write_text("inert")
        with self.assertRaisesRegex(m.VerificationError,"unexpected"):
            self.verify()

    def test_traversal_absolute_and_alias_paths(self):
        for name in ["../escape","/root","a/../b","a//b","a/./b","a\\b","a"*129,"https://x"]:
            with self.subTest(name=name):
                self.value["files"][name]=self.value["files"]["config.json"]
                with self.assertRaisesRegex(m.VerificationError,"invalid manifest path"):
                    self.verify()
                del self.value["files"][name]

    def test_symbolic_links_to_files_directories_and_root(self):
        shard=self.root/"nested/model-00.safetensors"
        shard.unlink()
        outside=self.base/"outside"
        outside.write_bytes(self.data["nested/model-00.safetensors"])
        shard.symlink_to(outside)
        with self.assertRaises(m.VerificationError):
            self.verify()
        shard.unlink()
        shard.write_bytes(self.data["nested/model-00.safetensors"])
        (self.root/"extra").symlink_to(self.base,target_is_directory=True)
        with self.assertRaises(m.VerificationError):
            self.verify()
        (self.root/"extra").unlink()
        alias=self.base/"alias"
        alias.symlink_to(self.root,target_is_directory=True)
        with self.assertRaises(OSError):
            m.verify(alias,self.value)
        with self.assertRaises(OSError):
            m.verify(alias/"nested",self.value)
        link=self.base/"manifest-link"
        link.symlink_to(self.manifest)
        with self.assertRaises(OSError):
            m.read_manifest(link)

    def test_hardlinks_and_fifos(self):
        path=self.root/"config.json"
        path.unlink()
        outside=self.base/"outside"
        outside.write_bytes(self.data["config.json"])
        os.link(outside,path)
        with self.assertRaises(m.VerificationError):
            self.verify()
        path.unlink()
        os.mkfifo(path)
        with self.assertRaises(m.VerificationError):
            self.verify()

    def test_duplicate_manifest_and_shard_index_entries(self):
        self.manifest.write_text('{"schema":1,"schema":1}')
        with self.assertRaisesRegex(m.VerificationError,"duplicate"):
            m.read_manifest(self.manifest)
        duplicate=b'{"weight_map":{"a":"nested/model-00.safetensors","a":"nested/model-01.safetensors"}}'
        self.change_index(duplicate)
        with self.assertRaisesRegex(m.VerificationError,"duplicate"):
            self.verify()

    def change_index(self,data):
        index="model.safetensors.index.json"
        (self.root/index).write_bytes(data)
        self.value["files"][index].update(size=len(data),sha256=hashlib.sha256(data).hexdigest(),
            git_blob_sha1=m.git_blob_sha1(len(data),data))

    def test_shard_index_unknown_and_missing_shard(self):
        for map_ in [{"t":"../escape.safetensors"},{"t":"not-listed.safetensors"},{"t":"nested/model-00.safetensors"}]:
            self.change_index(json.dumps({"weight_map":map_}).encode())
            with self.assertRaises(m.VerificationError):
                self.verify()

    def test_bounds_and_schema(self):
        for key,bad in [("size",True),("size",m.MAX_METADATA+1),("sha256","z"*64),("role","weights")]:
            with self.subTest(key=key,bad=bad):
                entry=self.value["files"]["config.json"]
                old=entry[key]
                entry[key]=bad
                with self.assertRaises(m.VerificationError):
                    self.verify()
                entry[key]=old
        self.manifest.write_bytes(b" "*(m.MAX_MANIFEST+1))
        with self.assertRaises(m.VerificationError):
            m.read_manifest(self.manifest)
        self.save()
        with patch.object(m,"MAX_FILES",3):
            with self.assertRaises(m.VerificationError):
                m.read_manifest(self.manifest)

    def test_declared_lfs_pointer_mismatch(self):
        self.value["files"]["nested/model-01.safetensors"]["git_blob_sha1"]="1"*40
        with self.assertRaisesRegex(m.VerificationError,"LFS pointer mismatch"):
            self.verify()

    def test_distinguish_git_blob_and_lfs_pointer(self):
        self.assertEqual(m.git_blob_sha1(0,b""),"e69de29bb2d1d6434b8b29ae775ad8c2e48c5391")
        pointer=m.standard_lfs_pointer(3,hashlib.sha256(b"abc").hexdigest())
        self.assertIn(b"size 3\n",pointer)
        self.assertNotEqual(m.git_blob_sha1(3,b"abc"),m.git_blob_sha1(len(pointer),pointer))


if __name__ == "__main__":
    unittest.main()
