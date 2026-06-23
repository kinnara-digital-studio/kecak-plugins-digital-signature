package com.kinnara.kecakplugins.digitalsignature.element;

import com.kinnara.kecakplugins.digitalsignature.exception.DigitalCertificateException;
import com.kinnara.kecakplugins.digitalsignature.util.PKCS12Utils;
import com.kinnarastudio.commons.Try;
import com.kinnarastudio.commons.jsonstream.JSONStream;
import org.bouncycastle.operator.OperatorCreationException;
import org.joget.apps.app.service.AppUtil;
import org.joget.apps.form.model.Form;
import org.joget.apps.form.model.FormData;
import org.joget.apps.form.model.FormRowSet;
import org.joget.apps.form.service.FormUtil;
import org.joget.commons.util.FileManager;
import org.joget.commons.util.LogUtil;
import org.joget.directory.model.Department;
import org.joget.directory.model.Employment;
import org.joget.directory.model.Organization;
import org.joget.directory.model.User;
import org.joget.directory.model.service.ExtDirectoryManager;
import org.joget.plugin.base.PluginManager;
import org.joget.workflow.model.WorkflowActivity;
import org.joget.workflow.model.service.WorkflowManager;
import org.joget.workflow.util.WorkflowUtil;
import org.json.JSONArray;
import org.json.JSONException;
import org.springframework.util.ResourceUtils;

import java.io.File;
import java.io.IOException;
import java.net.URL;
import java.security.KeyPair;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.UnrecoverableKeyException;
import java.security.cert.CertificateException;
import java.text.ParseException;
import java.util.*;
import java.util.stream.Stream;

import org.apache.pdfbox.multipdf.PDFMergerUtility;


/**
 * Upload and sign file
 */
public class PdfMerge extends org.joget.apps.form.lib.FileUpload {

    public final static String PATH_FORMUPLOADS = "wflow/app_formuploads/";

    @Override
    public FormRowSet formatData(FormData formData) {
        // 1. Get the submitted file names (Joget stores multi-upload files as a semicolon-separated string)
        String filesPathValue = FormUtil.getElementPropertyValue(this, formData);

        if (filesPathValue != null && !filesPathValue.trim().isEmpty()) {
            String[] fileNames = filesPathValue.split(";");

            // Only run the merge logic if there are 2 or more files selected
            if (fileNames.length > 1) {
                Form form = FormUtil.findRootForm(this);
                String formId = form.getPropertyString(FormUtil.PROPERTY_ID);
                String primaryKeyValue = form.getPrimaryKeyValue(formData);

                try {
                    PDFMergerUtility pdfMerger = new PDFMergerUtility();
                    int validFilesCount = 0;

                    // 2. Loop through and collect all valid PDF files
                    for (String fileName : fileNames) {
                        fileName = fileName.trim();
                        if (fileName.isEmpty()) continue;

                        // Check if file is in Joget's temporary upload directory (app_temp)
                        File pdfFile = new File(FileManager.getBaseDirectory() + File.separator + fileName);

                        // If it doesn't exist in temp, locate it in the permanent form uploads folder
                        if (!pdfFile.exists()) {
                            String uploadPath = "/formuploads/" + formId + "/" + primaryKeyValue + "/" + fileName;
                            URL fileUrl = ResourceUtils.getURL(uploadPath);
                            pdfFile = ResourceUtils.getFile(fileUrl.getPath());
                        }

                        // Safety check: Ensure the file exists and is actually a PDF
                        if (pdfFile.exists() && pdfFile.getName().toLowerCase().endsWith(".pdf")) {
                            pdfMerger.addSource(pdfFile);
                            validFilesCount++;
                        }
                    }

                    // 3. Execute merge if we have at least 2 valid sources
                    if (validFilesCount > 1) {
                        // Generate a unique name for the newly merged PDF
                        String mergedFileName = "merged_" + System.currentTimeMillis() + ".pdf";

                        // Target the main base directory so Joget handles the final moving/saving automatically
                        File destinationFile = new File(FileManager.getBaseDirectory() + File.separator + mergedFileName);
                        pdfMerger.setDestinationFileName(destinationFile.getAbsolutePath());

                        // Perform the merge operation
                        pdfMerger.mergeDocuments(null);
                        LogUtil.info(getClassName(), "Successfully merged " + validFilesCount + " PDFs into: " + mergedFileName);

                        // 4. Update the Form Data request parameter so Joget stores the MERGED filename instead of the original list
                        String paramName = FormUtil.getElementParameterName(this);
                        formData.addRequestParameterValues(paramName, new String[]{mergedFileName});
                    }

                } catch (Exception e) {
                    LogUtil.error(getClassName(), e, "Error while merging PDF documents: " + e.getMessage());

                    // Attach error message directly to the UI element
                    String paramName = FormUtil.getElementParameterName(this);
                    formData.addFileError(paramName, "PDF Merge failed: " + e.getMessage());
                    return null;
                }
            }
        }

        // Save data normally
        return super.formatData(formData);
    }

    protected String getOrganizationalUnit() {
        final String propValue = getPropertyString("organizationalUnit");
        if (!propValue.isEmpty()) {
            return propValue;
        }

        final ExtDirectoryManager directoryManager = (ExtDirectoryManager) AppUtil.getApplicationContext().getBean("directoryManager");

        final String username = WorkflowUtil.getCurrentUsername();
        final User user = directoryManager.getUserById(username);
        final Set<Employment> employments = (Set<Employment>) user.getEmployments();

        return Optional.ofNullable(employments)
                .map(Collection::stream)
                .orElseGet(Stream::empty)
                .map(Employment::getDepartment)
                .filter(Objects::nonNull)
                .map(Department::getName)
                .filter(Objects::nonNull)
                .findFirst()
                .orElse("");
    }

    protected String getOrganization() {
        final String propValue = getPropertyString("organization");
        if (!propValue.isEmpty()) {
            return propValue;
        }

        final ExtDirectoryManager directoryManager = (ExtDirectoryManager) AppUtil.getApplicationContext().getBean("directoryManager");

        final String orgId = WorkflowUtil.getCurrentUserOrgId();
        return Optional.of(orgId)
                .map(directoryManager::getOrganization)
                .map(Organization::getName)
                .orElse("");
    }

    @Override
    public String getName() {
        return "PDF Merge";
    }

    @Override
    public String getVersion() {
        PluginManager pluginManager = (PluginManager) AppUtil.getApplicationContext().getBean("pluginManager");
        ResourceBundle resourceBundle = pluginManager.getPluginMessageBundle(getClassName(), "/message/BuildNumber");
        return resourceBundle.getString("buildNumber");
    }

    @Override
    public String getDescription() {
        return getClass().getPackage().getImplementationTitle();
    }

    @Override
    public String getLabel() {
        return getName();
    }

    @Override
    public String getClassName() {
        return getClass().getName();
    }


    @Override
    public String getPropertyOptions() {
        try {
            JSONArray currentPluginProperties = new JSONArray(AppUtil.readPluginResource(getClassName(), "/properties/DigitalCertificateFileUpload.json", null, true, "/messages/DigitalCertificate"));
            JSONArray parentPluginProperties = new JSONArray(super.getPropertyOptions());

            // merge with parent's plugin properties
            JSONStream.of(currentPluginProperties, Try.onBiFunction(JSONArray::getJSONObject))
                    .forEach(parentPluginProperties::put);

            return parentPluginProperties.toString().replace("\"", "'");
        } catch (JSONException e) {
            LogUtil.error(getClassName(), e, e.getMessage());
            return super.getPropertyOptions();
        }
    }
}
