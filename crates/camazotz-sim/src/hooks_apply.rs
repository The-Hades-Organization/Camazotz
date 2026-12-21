//! Aplica a edição de um gancho a uma resposta já montada e marca a resposta como N5.

use camazotz_spec::{FidelityLevel, ResponseFidelity};

use crate::hooks::ReplyEdit;
use crate::json_body::replace_scalars;
use crate::plan::{Plan, Response};

/// Aplica `edit` a `response`. Em erro a resposta fica como estava e o motivo vai para o log de quem chamou.
///
/// `origin` diz qual gancho editou (`before_respond`, `on_spontaneous`); entra no motivo registrado no log.
pub(crate) fn apply_edit(
    plan: &Plan,
    response: &mut Response,
    request: Option<&[u8]>,
    edit: &ReplyEdit,
    origin: &str,
) -> Result<(), String> {
    if edit.fields.is_empty() && edit.json.is_empty() && edit.replacement.is_none() {
        return Ok(());
    }
    let mut bytes = match &edit.replacement {
        Some(replacement) => replacement.clone(),
        None => edited_bytes(plan, response, edit)?,
    };
    if edit.replacement.is_none() {
        plan.refresh_edited(&response.type_id, &mut bytes, request)
            .map_err(|_| "size or checksum could not be recomputed after the edit".to_owned())?;
    }
    response.bytes = bytes;
    response.fidelity = ResponseFidelity::at(FidelityLevel::Behavior);
    let note = format!("hook: {origin}");
    response.rewrite_reason = Some(match response.rewrite_reason.take() {
        Some(previous) => format!("{previous}; {note}"),
        None => note,
    });
    Ok(())
}

fn edited_bytes(plan: &Plan, response: &Response, edit: &ReplyEdit) -> Result<Vec<u8>, String> {
    let message = plan
        .spec()
        .messages
        .iter()
        .find(|message| message.id == response.type_id)
        .ok_or_else(|| format!("unknown message type `{}`", response.type_id))?;
    let mut bytes = response.bytes.clone();
    if !edit.json.is_empty() {
        let body = plan
            .spec()
            .bodies
            .iter()
            .find(|body| body.message == message.id)
            .ok_or_else(|| format!("`{}` has no JSON body in the specification", message.id))?;
        let edits: Vec<(&str, Vec<u8>)> = edit
            .json
            .iter()
            .map(|(path, literal)| (path.as_str(), literal.as_bytes().to_vec()))
            .collect();
        bytes = replace_scalars(message, body.field, &bytes, &edits)
            .ok_or_else(|| "a JSON path of the edit is not in the response body".to_owned())?
            .bytes;
    }
    if edit.fields.is_empty() {
        return Ok(bytes);
    }
    let layout = message
        .resolved_layout(&bytes)
        .ok_or_else(|| "the response does not fit the layout of its type".to_owned())?;
    for (name, value) in &edit.fields {
        let field = layout
            .fields
            .iter()
            .find(|field| &field.name == name)
            .ok_or_else(|| format!("`{}` has no field `{name}`", message.id))?;
        if value.len() != field.width {
            return Err(format!(
                "field `{name}` is {} byte(s) wide, the edit gives {}",
                field.width,
                value.len()
            ));
        }
        let slot = bytes
            .get_mut(field.offset..field.offset + field.width)
            .ok_or_else(|| format!("field `{name}` is outside the response"))?;
        slot.copy_from_slice(value);
    }
    Ok(bytes)
}
