import io
from pathlib import Path
from typing import Tuple, Optional
from datetime import datetime, timezone
from honeygrid.config import settings
from honeygrid.models import Token
from honeygrid.database import save_token
from honeygrid.core.generator import generate_unique_token_id

def generate_canary_pdf_bytes(token_id: str, label: str = "Confidential Payroll Decoy", document_title: str = "Confidential Compensation Review") -> bytes:
    """
    Generates a realistic corporate PDF document as in-memory bytes. It calls the canary URL two ways: an
    on-open action, which only some desktop readers run (browser viewers ignore it), and a link to click.
    The operator's label is deliberately left out of the document: it often says what the file really is.
    """
    from reportlab.lib.pagesizes import letter
    from reportlab.pdfgen import canvas
    from reportlab.lib import colors
    from reportlab.pdfbase.pdfdoc import PDFDictionary, PDFName, PDFString

    canary_url = f"{settings.HONEYGRID_BASE_URL}/t/{token_id}?source=pdf"

    buffer = io.BytesIO()
    c = canvas.Canvas(buffer, pagesize=letter)
    width, height = letter
    c.setTitle(document_title)
    c.setAuthor("Human Resources")
    c.setCreator("Microsoft Word")
    c.setProducer("Microsoft Word")
    c._doc.Catalog.OpenAction = PDFDictionary({"S": PDFName("URI"), "URI": PDFString(canary_url)})

    # Header banner
    c.setFillColor(colors.HexColor("#721c24"))
    c.rect(40, height - 80, width - 80, 40, fill=True, stroke=False)
    c.setFillColor(colors.white)
    c.setFont("Helvetica-Bold", 14)
    c.drawString(60, height - 65, "INTERNAL USE ONLY - STRICTLY CONFIDENTIAL")

    # Title & Subtitle
    c.setFillColor(colors.HexColor("#222222"))
    c.setFont("Helvetica-Bold", 18)
    c.drawString(50, height - 120, document_title)
    c.setFont("Helvetica", 10)
    c.setFillColor(colors.HexColor("#666666"))
    c.drawString(50, height - 138, "Department of Executive Compensation")

    # Body text
    c.setFont("Helvetica", 11)
    c.setFillColor(colors.HexColor("#333333"))
    y = height - 180
    for line in [
        "This document outlines executive compensation tiers, equity distributions,",
        "and restricted stock unit (RSU) vesting schedules for the current fiscal cycle.",
        "",
        "NOTICE: Any unauthorized viewing, copying, or dissemination of this document",
        "is strictly prohibited.",
        "",
        "The full schedule is held in the compensation portal:",
    ]:
        c.drawString(50, y, line)
        y -= 18

    c.setFont("Helvetica-Bold", 11)
    c.setFillColor(colors.HexColor("#0056b3"))
    c.drawString(50, y - 10, "Open the full compensation schedule")
    c.linkURL(canary_url, (50, y - 15, 450, y + 5), relative=0)

    c.save()
    return buffer.getvalue()

def create_canary_pdf(output_path: str, label: str = "Confidential Payroll Decoy", document_title: str = "Confidential Compensation Review", owner_id: Optional[str] = None, owner_email: Optional[str] = None) -> Tuple[Token, str]:
    """
    Generates a realistic corporate PDF document with an embedded canary beacon link, saves to disk if possible,
    and returns the Token model.
    """
    token_id = generate_unique_token_id("pdf")
    canary_url = f"{settings.HONEYGRID_BASE_URL}/t/{token_id}?source=pdf"
    
    pdf_bytes = generate_canary_pdf_bytes(token_id, label, document_title)
    
    resolved_path = output_path
    try:
        out_file = Path(output_path)
        out_file.parent.mkdir(parents=True, exist_ok=True)
        with open(out_file, "wb") as f:
            f.write(pdf_bytes)
        resolved_path = str(out_file.resolve())
    except Exception as e:
        print(f"[!] Warning: Could not write PDF to disk ({e}), in-memory generation remains available.")
        
    token = Token(
        id=token_id,
        token_type="canary_pdf",
        label=label,
        description=f"Canary PDF decoy document: {label}",
        created_at=datetime.now(timezone.utc).isoformat(),
        owner_id=owner_id,
        owner_email=owner_email,
        metadata={"canary_url": canary_url, "file_path": resolved_path}
    )
    save_token(token)
    return token, resolved_path

