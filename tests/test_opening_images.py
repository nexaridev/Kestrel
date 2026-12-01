import io
import os
os.environ.setdefault('QT_QPA_PLATFORM','offscreen')
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from PIL import Image
from PIL.PngImagePlugin import PngInfo
from PySide6.QtWidgets import QApplication,QPushButton
from PySide6.QtCore import QMimeData,QUrl,QPointF,Qt
from PySide6.QtGui import QDragEnterEvent,QDropEvent
from kestrel.core.analysis import analyze
from kestrel.core.images import save_clean_png
from kestrel.ui.main_window import MainWindow


class OpeningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app=QApplication.instance() or QApplication([])

    def test_center_button_opens_picker(self):
        window=MainWindow()
        with patch('kestrel.ui.main_window.QFileDialog.getOpenFileName',return_value=('','')) as picker:
            window.welcome.findChild(QPushButton,'primary').click()
        picker.assert_called_once()
        window.close()

    def test_file_drop_passes_path_to_normal_opening(self):
        window=MainWindow()
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'sample.exe'
            path.write_bytes(b'fixture')
            mime=QMimeData()
            mime.setUrls([QUrl.fromLocalFile(str(path))])
            event=QDropEvent(QPointF(10,10),Qt.CopyAction,mime,Qt.LeftButton,Qt.NoModifier)
            with patch.object(window,'open_file') as opening:
                self.assertTrue(window.eventFilter(window.view,event))
                self.assertEqual(Path(opening.call_args.args[0]),path)
        window.close()

    def test_image_metadata_trailing_bytes_and_clean_export(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            source=root/'private.png'
            image=Image.new('RGB',(5,5),'red')
            info=PngInfo()
            info.add_itxt('Description','Private location')
            image.save(source,pnginfo=info)
            source.write_bytes(source.read_bytes()+b'extra trailing data')
            original=source.read_bytes()
            result=analyze(str(source))
            self.assertIsNone(result.error)
            self.assertTrue(any('Trailing' in entry.name for entry in result.entries))
            metadata=next(e for e in result.entries if e.content_type=='metadata')
            self.assertIn('Private location',metadata.payload.decode('utf-8'))
            clean=root/'clean.png'
            save_clean_png(original,clean)
            with Image.open(clean) as output:
                self.assertNotIn('Description',output.info)
                self.assertEqual(output.convert('RGB').tobytes(),image.tobytes())
            self.assertNotIn(b'extra trailing data',clean.read_bytes())
            self.assertEqual(source.read_bytes(),original)
            with self.assertRaises(FileExistsError):
                save_clean_png(original,clean)

    def test_startup_file_reaches_gui_opening(self):
        from kestrel import app as application
        with patch.object(application,'QApplication') as app_factory, patch.object(application,'configure_application'), patch.object(application,'MainWindow') as window_factory, patch.object(application.QTimer,'singleShot',side_effect=lambda delay,callback: callback()):
            app_factory.return_value.exec.return_value=0
            self.assertEqual(application.main(['C:/analysis/sample.exe']),0)
            window_factory.return_value.open_file.assert_called_once_with('C:/analysis/sample.exe')

    def test_jpeg_exif_gps_and_original_metadata_are_removed(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            source=root/'photo.jpg'
            exif=Image.Exif()
            exif[271]='Private Camera'
            exif[315]='Private Author'
            exif[34853]={1:'N',2:(10.0,20.0,30.0),3:'E',4:(40.0,50.0,0.0)}
            Image.new('RGB',(4,3),'blue').save(source,exif=exif,icc_profile=b'private-profile')
            result=analyze(str(source))
            metadata=next(e for e in result.entries if e.content_type=='metadata').payload.decode('utf-8')
            self.assertIn('Private Camera',metadata)
            self.assertIn('GPSLatitude',metadata)
            self.assertTrue(any('JPEG metadata' in entry.name for entry in result.entries))
            clean=root/'clean.png'
            save_clean_png(source.read_bytes(),clean,'New description')
            with Image.open(clean) as output:
                self.assertFalse(output.getexif())
                self.assertNotIn('icc_profile',output.info)
                self.assertEqual(output.info['Description'],'New description')
