"""
================================================================================
 MÓDULO 3A: PARSER DE RESPUESTAS HTML Y ANÁLISIS DEL DOM
================================================================================
 Parser ligero y robusto basado en la biblioteca estándar html.parser:
 - Extracción exhaustiva de formularios (<form>) y sus atributos (action, method)
 - Mapeo de controles de entrada (<input>, <textarea>, <select>, <button>)
 - Generación automática de payloads por defecto para pruebas de QA
 - Detección de campos de estado ASP.NET (__VIEWSTATE, __EVENTVALIDATION)
 - Extracción de metadatos (<title>, <meta tags>)
================================================================================
"""

from html.parser import HTMLParser
from typing import Dict, List, Optional, Any
from urllib.parse import urljoin


class FormElement:
    """Representa un control dentro de un formulario HTML (<input>, <textarea>, etc.)."""

    def __init__(self, tag: str, attrs: Dict[str, str]):
        self.tag = tag.lower()
        self.attrs = attrs
        self.name = attrs.get("name")
        self.input_type = attrs.get("type", "text").lower() if self.tag == "input" else self.tag
        self.value = attrs.get("value", "")
        self.required = "required" in attrs
        self.maxlength = attrs.get("maxlength")
        self.options: List[str] = []  # Para elementos <select>

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tag": self.tag,
            "name": self.name,
            "type": self.input_type,
            "value": self.value,
            "required": self.required,
            "maxlength": self.maxlength,
            "options": self.options if self.tag == "select" else None,
        }


class HTMLForm:
    """Representa un formulario HTML con sus atributos y controles asociados."""

    def __init__(self, action: str = "", method: str = "GET", form_id: str = "", name: str = ""):
        self.action = action
        self.method = method.upper()
        self.form_id = form_id
        self.name = name
        self.elements: List[FormElement] = []

    def add_element(self, element: FormElement):
        self.elements.append(element)

    def get_element(self, name: str) -> Optional[FormElement]:
        """Busca un control del formulario por su atributo 'name'."""
        for elem in self.elements:
            if elem.name == name:
                return elem
        return None

    def get_default_data(self) -> Dict[str, str]:
        """
        Genera un diccionario con los valores por defecto de todos los campos nombrados.
        Ideal para pruebas de regresión y verificación de flujos en QA.
        """
        data = {}
        for elem in self.elements:
            if elem.name and elem.input_type not in ["submit", "button", "reset"]:
                data[elem.name] = elem.value
        return data

    def get_aspnet_state_fields(self) -> Dict[str, str]:
        """Extrae campos de estado específicos de ASP.NET WebForms."""
        aspnet_keys = ["__VIEWSTATE", "__EVENTVALIDATION", "__VIEWSTATEGENERATOR", "__EVENTTARGET", "__EVENTARGUMENT"]
        state = {}
        for elem in self.elements:
            if elem.name in aspnet_keys:
                state[elem.name] = elem.value
        return state

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action": self.action,
            "method": self.method,
            "id": self.form_id,
            "name": self.name,
            "elements_count": len(self.elements),
            "elements": [e.to_dict() for e in self.elements],
            "default_data": self.get_default_data(),
            "aspnet_state": self.get_aspnet_state_fields(),
        }


class _DOMScraper(HTMLParser):
    """Parser interno de eventos HTML."""

    def __init__(self):
        super().__init__()
        self.title: Optional[str] = None
        self._in_title = False
        self.meta_tags: List[Dict[str, str]] = []
        self.forms: List[HTMLForm] = []
        self.orphan_inputs: List[FormElement] = []

        self._current_form: Optional[HTMLForm] = None
        self._current_select: Optional[FormElement] = None
        self._current_textarea: Optional[FormElement] = None

    def handle_starttag(self, tag: str, attrs_list: List[tuple]):
        tag = tag.lower()
        attrs = {k.lower(): (v or "") for k, v in attrs_list}

        if tag == "title":
            self._in_title = True

        elif tag == "meta":
            self.meta_tags.append(attrs)

        elif tag == "form":
            action = attrs.get("action", "")
            method = attrs.get("method", "GET")
            form_id = attrs.get("id", "")
            name = attrs.get("name", "")
            self._current_form = HTMLForm(action=action, method=method, form_id=form_id, name=name)
            self.forms.append(self._current_form)

        elif tag == "input":
            elem = FormElement(tag="input", attrs=attrs)
            if self._current_form:
                self._current_form.add_element(elem)
            else:
                self.orphan_inputs.append(elem)

        elif tag == "select":
            elem = FormElement(tag="select", attrs=attrs)
            self._current_select = elem
            if self._current_form:
                self._current_form.add_element(elem)
            else:
                self.orphan_inputs.append(elem)

        elif tag == "option":
            val = attrs.get("value", "")
            if self._current_select:
                self._current_select.options.append(val)

        elif tag == "textarea":
            elem = FormElement(tag="textarea", attrs=attrs)
            self._current_textarea = elem
            if self._current_form:
                self._current_form.add_element(elem)
            else:
                self.orphan_inputs.append(elem)

    def handle_endtag(self, tag: str):
        tag = tag.lower()
        if tag == "title":
            self._in_title = False
        elif tag == "form":
            self._current_form = None
        elif tag == "select":
            self._current_select = None
        elif tag == "textarea":
            self._current_textarea = None

    def handle_data(self, data: str):
        if self._in_title:
            self.title = (self.title or "") + data
        elif self._current_textarea:
            self._current_textarea.value += data


class HTMLResponseParser:
    """
    Analizador estructurado de respuestas HTML.
    Extrae formularios, campos, metadatos y valores por defecto.
    """

    def __init__(self, html_content: str, base_url: str = ""):
        self.raw_html = html_content or ""
        self.base_url = base_url
        self._scraper = _DOMScraper()
        if self.raw_html.strip():
            self._scraper.feed(self.raw_html)

    @property
    def title(self) -> Optional[str]:
        return self._scraper.title.strip() if self._scraper.title else None

    @property
    def meta_tags(self) -> List[Dict[str, str]]:
        return self._scraper.meta_tags

    @property
    def forms(self) -> List[HTMLForm]:
        return self._scraper.forms

    @property
    def orphan_inputs(self) -> List[FormElement]:
        return self._scraper.orphan_inputs

    def get_form(self, index: int = 0) -> Optional[HTMLForm]:
        """Retorna el formulario por índice."""
        if 0 <= index < len(self.forms):
            return self.forms[index]
        return None

    def get_form_by_id(self, form_id: str) -> Optional[HTMLForm]:
        """Retorna el primer formulario cuyo atributo id coincida."""
        for form in self.forms:
            if form.form_id == form_id:
                return form
        return None

    def resolve_action_url(self, form: HTMLForm) -> str:
        """Resuelve la URL absoluta de envío del formulario."""
        action = form.action or ""
        if not self.base_url:
            return action
        return urljoin(self.base_url, action)

    def summary(self) -> Dict[str, Any]:
        """Resumen del análisis del documento HTML."""
        return {
            "title": self.title,
            "forms_count": len(self.forms),
            "meta_tags_count": len(self.meta_tags),
            "forms": [f.to_dict() for f in self.forms],
            "orphan_inputs_count": len(self.orphan_inputs),
        }
